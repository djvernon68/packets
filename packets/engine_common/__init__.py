# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The control plane every packets engine shares.

rtengine (routing) and nfengine (flow export) are configured, saved and
served the same way, and this package is that common part. It holds no
engine of its own and nothing on any engine's data path.

Layout::

    errors.py     the exceptions the control plane raises
    config.py     the revisioned configuration document: schema
                  validation, diffs, secret redaction, the ``api`` section
    persist.py    the startup file: load, atomic save, and the
                  StartupConfigMixin an engine uses for write memory
    showview.py   declared query parameters for ``show`` views
    api/          the optional REST API: app factory, bridge, token auth,
                  server thread, and the ``/engine/*`` endpoints

An engine provides its own schema (a :class:`config.ConfigStore`
subclass), its change handling, its ``show`` and ``clear`` handlers and,
for the API, its own blueprints and OpenAPI document. Nothing here imports
an engine, and nothing outside ``api/`` imports Flask.
"""
