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
import os
import tempfile

from packets.routing.rtengine.errors import ConfigError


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
