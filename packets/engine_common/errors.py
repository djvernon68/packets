# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""Exceptions the engines raise deliberately.

Shared by every engine in packets (rtengine, nfengine): the configuration
store, the saving code and the REST layer raise these, whichever engine
they serve. They live in their own module so that any engine module can
import them without importing an engine package's ``__init__``. Every one
of them carries the fields the REST layer needs to build its uniform error
body (``{error, detail, path}``), so the translation there is a lookup
rather than a set of ``isinstance`` special cases.

An engine's own never-raise surfaces -- rtengine's RIB, the codec
primitives -- do not use these. They report by return value. These are for
the control plane: configuration, lifecycle and command submission, where
an exception is the honest answer and the caller is a human or an HTTP
client.
"""

__all__ = ['EngineError', 'ConfigError', 'ConflictError', 'ApplyError',
           'UnavailableError', 'PreconditionFailed']


class EngineError(Exception):
    """Base class for every error the engine raises deliberately.

    ``error`` is the token the REST layer puts in the response body; each
    subclass sets it. ``detail`` is human readable, ``path`` is the config
    or resource path the failure applies to, or None.
    """

    error = 'Error'

    def __init__(self, detail, path=None):
        super(EngineError, self).__init__(detail)
        self.detail = detail
        self.path = path

    def as_dict(self):
        """Return the uniform error body for this exception."""
        return {'error': self.error, 'detail': self.detail, 'path': self.path}


class ConfigError(EngineError):
    """A configuration document, or a change to one, was rejected.

    Raised by schema validation and by an engine's prepare phase. The
    running configuration and its revision are untouched when this is
    raised: nothing has been committed yet.
    """

    error = 'Invalid'


class ConflictError(EngineError):
    """A change collided with existing state.

    A collection with a ``max_keys`` limit raises this when the limit is
    exceeded -- for example rtengine's single ``router bgp`` rule: a
    second ASN is a conflict, not an invalid document.
    """

    error = 'Conflict'


class ApplyError(EngineError):
    """A commit failed after part of the change had already been applied.

    ``rolled_back`` says whether the parts that had already committed were
    given the previous configuration back. Rollback is best effort by
    design: runtime side effects caused before the failure (a reset
    session, a closed socket) are not undone, and the running
    configuration does not advance either way.
    """

    error = 'ApplyFailed'

    def __init__(self, detail, rolled_back=False, path=None):
        super(ApplyError, self).__init__(detail, path)
        self.rolled_back = rolled_back

    def as_dict(self):
        body = super(ApplyError, self).as_dict()
        body['rolled_back'] = self.rolled_back
        return body


class UnavailableError(EngineError):
    """The engine is not running, or is shutting down, so it cannot serve.

    Submitting work to a stopped engine raises this rather than blocking
    forever on a loop that will never run the callback.
    """

    error = 'Unavailable'


class PreconditionFailed(EngineError):
    """An ``if_revision`` guard did not match the running revision.

    Optimistic concurrency for configuration changes: the caller read
    revision N, someone else committed N+1, and the caller's change is
    refused rather than silently applied on top of state it never saw.
    """

    error = 'PreconditionFailed'

    def __init__(self, detail, expected=None, actual=None, path=None):
        super(PreconditionFailed, self).__init__(detail, path)
        self.expected = expected
        self.actual = actual

    def as_dict(self):
        body = super(PreconditionFailed, self).as_dict()
        body['expected'] = self.expected
        body['revision'] = self.actual
        return body
