# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""Declared query parameters for ``show`` views.

Shared by every engine: a ``show`` handler declares the keywords it takes
with :func:`show_view`, and the engine calls :func:`check_query_params`
before the handler, so a parameter a view does not take is refused with a
400 rather than silently ignored.
"""

from packets.engine_common.errors import ConfigError


def show_view(fn, params=()):
    """Declare which query parameters a ``show`` handler accepts.

    The engine refuses any other keyword before calling the handler, so a
    client that sends ``?offset=`` to a view that does not page gets a 400
    naming the parameter rather than a 200 with the whole, unpaged result.
    Handlers are usually written ``(*args, **kwargs)`` to take the path's
    trailing segments, and such a signature swallows every keyword: nothing
    after the call could tell an ignored parameter from a used one, so the
    declaration has to come first.

    A handler that is not wrapped keeps the older behaviour: a keyword its
    signature cannot take is reported as a 400, and one it swallows is
    ignored. Wrap every handler.

    :param fn: the handler.
    :param params: the keyword names it accepts, e.g. ``('limit', 'offset')``.
    :return: a callable with a ``query_params`` frozenset.
    """
    def view(*args, **kwargs):
        return fn(*args, **kwargs)

    view.query_params = frozenset(params)
    view.__doc__ = getattr(fn, '__doc__', None)
    view.__name__ = getattr(fn, '__name__', 'view')
    return view


def check_query_params(handler, path, kwargs):
    """Refuse keywords a declared ``show`` view does not take.

    :param handler: the view; checked only when it declares
        ``query_params`` (see :func:`show_view`).
    :param path: the registered path, for the message.
    :param kwargs: the keywords the caller sent.
    :raises ConfigError: one of them is not accepted.
    """
    allowed = getattr(handler, 'query_params', None)
    if allowed is None:
        return
    unknown = sorted(set(kwargs) - allowed)
    if unknown:
        raise ConfigError(
            '%r does not accept the query parameter %r; it accepts %s'
            % ('show ' + ' '.join(path), unknown[0],
               ', '.join(sorted(allowed)) or 'none'),
            path=unknown[0])

