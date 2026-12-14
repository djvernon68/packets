# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The startup configuration: reading it, and saving the running one over it.

Until 2.4.7 the engine read its ``--config`` file once and never wrote it,
so every change made over REST was lost at the next restart, with no
warning. This module is the other half of IOS's running-config /
startup-config pair: :class:`ConfigFile` remembers where the startup
document lives and which revision was last written there, and
``write memory`` (``POST /api/v1/write-memory``) or ``--autosave`` puts the
running document back.

**The format is JSON and nothing else.** One format means one parser, one
set of error messages and a file the engine can write back without losing
anything an operator put there: a YAML file's comments would not survive a
round trip, and silently replacing a commented YAML file with JSON is worse
than refusing to read it in the first place.

**A save is atomic.** The document is written to a temporary file in the
same directory, flushed to disk, and renamed over the original; then the
directory itself is flushed so the rename survives a power cut. A crash at
any point leaves either the old file or the new one, never half of either.
The file is created mode ``0600`` because it holds the real secrets --
neighbour passwords, an inline API token -- not the ``"<redacted>"``
placeholders the API shows.
"""

import json
import logging
import os
import tempfile

from packets.engine_common.errors import (ApplyError, ConfigError,
                                          ConflictError)

_log = logging.getLogger(__name__)


def load_document(path):
    """Read a configuration document from a JSON file.

    :param path: the file.
    :return: the document, as plain dicts and lists.
    :raises ConfigError: it cannot be read, is not JSON, or is not a
        mapping. A JSON syntax error names the line and column.
    """
    try:
        with open(path, 'r') as handle:
            text = handle.read()
    except (IOError, OSError) as exc:
        raise ConfigError('cannot read %s: %s' % (path, exc), path=path)
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise ConfigError('%s is not valid JSON (the configuration must be '
                          'a JSON document): %s' % (path, exc), path=path)
    if document is None:
        raise ConfigError('%s holds no configuration' % (path,), path=path)
    if not isinstance(document, dict):
        raise ConfigError('%s must hold a mapping of configuration '
                          'sections, not %s'
                          % (path, type(document).__name__), path=path)
    return document


def write_document(path, document):
    """Write a document to ``path`` atomically, readable only by its owner.

    :param path: the destination.
    :param document: plain dicts and lists.
    :raises OSError: the directory cannot be written, the disk is full,
        and so on. Nothing at ``path`` has changed when this is raised.
    """
    path = os.path.abspath(path)
    directory = os.path.dirname(path)
    text = json.dumps(document, indent=2, sort_keys=True) + '\n'
    # mkstemp creates the file 0600 and in the destination's directory, so
    # the rename below is a rename within one filesystem, which is what
    # makes it atomic.
    handle, temp = tempfile.mkstemp(
        dir=directory, prefix='.%s.' % os.path.basename(path), suffix='.tmp')
    try:
        with os.fdopen(handle, 'w') as out:
            out.write(text)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    _fsync_directory(directory)


def _fsync_directory(directory):
    """Flush a directory entry, so a rename into it survives a power cut.

    Not every platform can open a directory for this; where it cannot, the
    rename is still atomic, only not yet durable, which is the best that
    platform offers.
    """
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class ConfigFile(object):
    """Where the startup configuration lives, and what was last saved there.

    :param path: the startup file, usually ``--config``.
    :param saved_revision: the running revision that the file currently
        matches. The command sets it to the revision the file was loaded
        as, since at that moment the two are the same document.
    :param autosave: save after every committed change.
    """

    def __init__(self, path, saved_revision=None, autosave=False):
        self.path = os.path.abspath(path)
        self.saved_revision = saved_revision
        self.autosave = bool(autosave)
        #: Why the most recent save failed, or None after a good one.
        self.last_error = None

    def save(self, document, revision):
        """Write ``document`` as the startup configuration.

        :param document: the unredacted running document.
        :param revision: the running revision it is.
        :raises OSError: the write failed; ``saved_revision`` is unchanged
            and ``last_error`` says why.
        """
        try:
            write_document(self.path, document)
        except OSError as exc:
            self.last_error = '%s: %s' % (type(exc).__name__, exc)
            raise
        self.saved_revision = revision
        self.last_error = None

    def read(self):
        """Return the document currently saved in the file.

        :raises ConfigError: it cannot be read or parsed.
        """
        return load_document(self.path)

    def as_dict(self, running_revision):
        """The ``config`` block of ``/engine/status``.

        :param running_revision: the engine's current revision.
        """
        return {'file': self.path,
                'saved-revision': self.saved_revision,
                'unsaved': self.saved_revision != running_revision,
                'autosave': self.autosave,
                'last-save-error': self.last_error}


class StartupConfigMixin(object):
    """The startup configuration, for an engine: save, read back, autosave.

    Shared by every engine. The engine provides ``name``, ``store`` (a
    :class:`~packets.engine_common.config.ConfigStore`), ``revision`` and
    ``_call(fn, *args)``, which runs ``fn`` where the engine's state may be
    touched; it calls :meth:`_autosave` after every commit. ``config_file``
    starts as None, and :meth:`attach_config_file` sets it.
    """

    #: The startup configuration file (:class:`ConfigFile`), or None when
    #: the engine was not given one. ``write memory`` and autosave need it.
    config_file = None

    def attach_config_file(self, path, autosave=None):
        """Give the engine its startup file, so it can be saved back.

        The running revision is recorded as saved: call this once the
        engine holds the document that was loaded from ``path``. Any
        value that was changed after loading (a command-line override, for
        example) is saved with everything else by the next
        :meth:`write_memory`.

        :param path: the startup file, or None for none.
        :param autosave: save every committed change; defaults to the
            document's ``api.autosave``.
        :raises ConfigError: autosave is on but there is no file to save to.
        """
        if autosave is None:
            autosave = bool(self.store.value(('api', 'autosave')))
        if path is None:
            if autosave:
                raise ConfigError('autosave needs a startup file to save to: '
                                  'start the engine with --config',
                                  path='api.autosave')
            self.config_file = None
            return
        self.config_file = ConfigFile(path, saved_revision=self.revision,
                                      autosave=autosave)

    def _autosave(self, revision):
        """Save a committed change when autosave is on.

        A failed save does not undo the change: the change is already
        running, and unwinding it because a disk is full would turn a
        storage problem into an outage. The failure is logged and kept in
        ``config_file.last_error``, which the API reports with the change
        and in ``/engine/status``.
        """
        config_file = self.config_file
        if config_file is None or not config_file.autosave:
            return
        try:
            config_file.save(self.store.document(redact=False), revision)
        except OSError:
            _log.error('%s: autosave of revision %d to %s failed: %s',
                       self.name, revision, config_file.path,
                       config_file.last_error)

    def write_memory(self):
        """Save the running configuration as the startup configuration.

        IOS ``write memory``: the document goes to the file the engine was
        started from, atomically, with its secrets intact.

        :return: ``{'revision': n, 'saved-revision': n, 'file': path}``.
        :raises ConflictError: the engine has no startup file to save to.
        :raises ApplyError: the write failed; the file is unchanged.
        """
        return self._call(self._do_write_memory)

    def _do_write_memory(self):
        config_file = self.config_file
        if config_file is None:
            raise ConflictError('there is no startup configuration file to '
                                'save to: start the engine with --config')
        revision = self.store.revision
        try:
            config_file.save(self.store.document(redact=False), revision)
        except OSError:
            raise ApplyError('cannot save the configuration to %s: %s'
                             % (config_file.path, config_file.last_error),
                             rolled_back=True)
        return {'revision': revision,
                'saved-revision': config_file.saved_revision,
                'file': config_file.path}

    def startup_config(self, redact=True):
        """Return the document saved in the startup file.

        :param redact: replace secrets with ``"<redacted>"``, as
            :meth:`running_config` does.
        :raises ConflictError: the engine has no startup file.
        :raises ConfigError: the file cannot be read or parsed.
        """
        config_file = self.config_file
        if config_file is None:
            raise ConflictError('there is no startup configuration file: '
                                'the engine was started without --config')
        document = config_file.read()
        return self.store.redacted_copy(document) if redact else document

    def unsaved_changes(self):
        """True when the running revision is not the one last saved.

        Always False without a startup file, since there is nothing the
        running configuration could be out of step with.
        """
        config_file = self.config_file
        return (config_file is not None
                and config_file.saved_revision != self.store.revision)
