# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""Keeping the cyclic garbage collector off the route table (P-4).

A route costs six objects the cyclic collector tracks: the BGP
destination and its path list, the path, the core destination and its
route list, and the core route. A million-path table is six million of
them, and CPython runs a full collection whenever the objects promoted
since the last one reach a quarter of those already there -- so a table
load runs one full collection after another over a table that is all
live and has nothing to collect. Measured on a 1M-path load (bgperf2
shape, 10 peers, 2026-12-04): 17 full collections took 2.2 of 8.2 CPU
seconds, and the worst single one held the event loop for 419 ms, which
is most of the loop lag that load showed.

The policy: a timer on the engine's loop looks every
:data:`FREEZE_INTERVAL` at how hard the collector's young generations
have been working. A table load -- many long-lived containers arriving --
shows up as at least :data:`LOAD_GEN1` generation-1 collections in an
interval; ordinary churn does not. While that lasts, and once more when it
ends, the policy collects the young generations and then moves everything
that survived into the permanent generation with :func:`gc.freeze`. Full
collections then scan only what arrived since. The signal is the
collector's own, so it holds for any protocol and for allocation that
happens outside a selection pass (session reads, the core RIB's drain).

What it costs. :func:`gc.freeze` is process-wide, and a frozen object is
never examined for cycles again until :func:`gc.unfreeze`. Nothing is
freed early -- freezing only ever keeps objects -- and reference counting
still frees everything acyclic, which is every route, path and destination
the engine drops. What it can hold on to is cyclic garbage that had already
reached the oldest generation when a freeze ran. So the young generations
are collected before every freeze, and while the engine is idle a
reconciliation unfreezes, runs one full collection and freezes again, at
most once per :data:`RECONCILE_INTERVAL`. That one collection is the pause
the policy otherwise avoids (about 0.5 s at a million paths), which is why
it waits for an idle engine and is rare.

Off by default for an embedded :class:`~packets.routing.rtengine.engine.
Engine`, because a library has no business changing its host's collector;
the ``rtengine`` daemon turns it on (``--no-gc-freeze`` turns it off).
"""

import gc
import time

# How often the timer looks, and the shortest gap between two freezes.
FREEZE_INTERVAL = 0.25

# Generation-1 collections in one interval that mean a load is under way.
# CPython runs one per ten generation-0 collections, and a generation-0
# collection per 700 net new tracked objects, so this is roughly 35,000
# long-lived containers in a quarter of a second -- about 6,000 routes.
# Churn of a few hundred updates a second is nowhere near it.
LOAD_GEN1 = 5

# How long the engine must have been out of a load, and how long since the
# last reconciliation, before one runs.
IDLE_BEFORE_RECONCILE = 5.0
RECONCILE_INTERVAL = 3600.0


def _gen1_collections():
    return gc.get_stats()[1]['collections']


class GcPolicy(object):
    """Decide when to freeze the collector's view of the table.

    :param enabled: False makes every method a no-op.
    :param clock: monotonic time source, replaceable for tests.
    """

    __slots__ = ('enabled', 'clock', 'freezes', 'reconciles',
                 'reconcile_ms', 'young_collected', '_last_busy',
                 '_last_reconcile', '_dirty', '_loading', '_gen1',
                 '_loop', '_handle')

    def __init__(self, enabled=False, clock=time.monotonic):
        self.enabled = bool(enabled)
        self.clock = clock
        self.freezes = 0
        self.reconciles = 0
        self.reconcile_ms = 0.0
        self.young_collected = 0
        now = clock()
        self._last_busy = now
        self._last_reconcile = now
        # Something was frozen since the last reconciliation.
        self._dirty = False
        # The previous interval looked like a load.
        self._loading = False
        self._gen1 = _gen1_collections()
        self._loop = None
        self._handle = None

    # --- the timer ----------------------------------------------------------

    def start(self, loop):
        """Begin looking, on the engine's loop. Idempotent."""
        if not self.enabled or self._handle is not None:
            return
        self._loop = loop
        self._gen1 = _gen1_collections()
        self._handle = loop.call_later(FREEZE_INTERVAL, self._timer)

    def cancel(self):
        """Stop looking. Idempotent; freezes nothing and unfreezes nothing."""
        if self._handle is not None:
            self._handle.cancel()
            self._handle = None
        self._loop = None

    def _timer(self):
        self._handle = None
        try:
            self.tick()
        finally:
            if self._loop is not None and self.enabled:
                self._handle = self._loop.call_later(FREEZE_INTERVAL,
                                                     self._timer)

    def tick(self, gen1=None):
        """One look. Called by the timer; callable directly in tests.

        :param gen1: the cumulative generation-1 collection count, or None
            to read it from :mod:`gc`.
        :return: 'freeze', 'reconcile' or None.
        """
        if not self.enabled:
            return None
        if gen1 is None:
            gen1 = _gen1_collections()
        delta, self._gen1 = gen1 - self._gen1, gen1
        now = self.clock()
        if delta >= LOAD_GEN1:
            self._last_busy = now
            self._loading = True
            self._freeze()
            return 'freeze'
        if self._loading:
            # The interval that ended a load: what arrived in it would
            # otherwise be promoted -- and scanned -- once more.
            self._loading = False
            self._freeze()
            return 'freeze'
        if (self._dirty and
                now - self._last_busy >= IDLE_BEFORE_RECONCILE and
                now - self._last_reconcile >= RECONCILE_INTERVAL):
            self.reconcile(now)
            return 'reconcile'
        return None

    # --- the actions --------------------------------------------------------

    def _freeze(self):
        # Young garbage first, so cycles that died during the interval are
        # collected rather than frozen. Generations 0 and 1 hold only what
        # arrived since the last collection of them, which is cheap.
        self.young_collected += gc.collect(1)
        self._gen1 = _gen1_collections()
        gc.freeze()
        self.freezes += 1
        self._dirty = True

    def reconcile(self, now=None):
        """Unfreeze, collect everything once, freeze again.

        :return: the number of objects the full collection freed.
        """
        if now is None:
            now = self.clock()
        started = time.perf_counter()
        gc.unfreeze()
        freed = gc.collect()
        gc.freeze()
        self.reconcile_ms = (time.perf_counter() - started) * 1000.0
        self.reconciles += 1
        self._last_reconcile = now
        self._dirty = False
        self._gen1 = _gen1_collections()
        return freed

    def release(self):
        """Give the host back an ordinary collector (engine stop)."""
        self.cancel()
        if self.enabled and (self.freezes or self.reconciles):
            gc.unfreeze()

    def stats(self):
        """Counters for health output; plain types only."""
        return {
            'gc-freeze': self.enabled,
            'freezes': self.freezes,
            'reconciles': self.reconciles,
            'last-reconcile-ms': round(self.reconcile_ms, 1),
            'young-collected': self.young_collected,
            'frozen-objects': gc.get_freeze_count() if self.enabled else 0,
        }
