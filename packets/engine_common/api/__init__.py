# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The REST API machinery every engine shares.

Layout::

    bridge.py         CommandBridge: the one door from a request thread
    auth.py           bearer token, constant-time compare, bind policy
    app.py            create_app: wiring, limits, error translation
    routes_engine.py  status, health, running and startup configuration,
                      openapi.json, config schema
    server.py         ApiServer: werkzeug server on its own thread

``app``, ``routes_engine`` and ``server`` import Flask and Werkzeug, which
ship as the optional ``api`` extra; ``bridge`` and ``auth`` do not. This
``__init__`` imports nothing, so each of those can be imported on its own.
An engine builds its API from these with its own blueprints, URL
converters and OpenAPI document; rtengine's is
:mod:`packets.routing.rtengine.api`.
"""
