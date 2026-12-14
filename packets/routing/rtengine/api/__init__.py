# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""rtengine's REST API: a Flask application beside the engine's loop.

The API is an optional extra, and this package is the only part of rtengine
that imports Flask. The engine itself must build, start, peer and route on a
machine where Flask is not installed -- that is what makes it embeddable --
so nothing under ``packets.routing.rtengine`` outside this directory may
import anything from here at module scope.

The machinery every engine shares -- the application factory, the bridge,
authentication, the server thread and the ``/engine/*`` endpoints -- is in
:mod:`packets.engine_common.api`. This package adds rtengine's own routes,
URL converters and OpenAPI document, and binds them into
:func:`create_app` and :class:`ApiServer`.

Layout::

    converters.py      URL converters for prefixes, addresses, AS numbers
    routes_plugins.py  GET /engine/plugins
    routes_config.py   the IOS-shaped configuration resource tree
    routes_show.py     GET /show/... operational views
    routes_clear.py    POST /clear/... actions
    openapi.json       the specification, hand-maintained, test-enforced

Typical use, from an application that already has an engine::

    from packets.routing.rtengine.api import ApiServer

    server = ApiServer(engine, bind='127.0.0.1:8179').start()
    ...
    server.stop()

or, more simply, ``engine.serve_api()``. Importing this package requires
Flask; importing ``packets.engine_common.api.bridge`` does not, which is
what lets a non-HTTP front end reuse the thread-crossing rules without the
dependency.
"""

import os

try:
    from packets.engine_common.api import app as _app
    from packets.engine_common.api import server as _server
except ImportError as exc:                       # pragma: no cover
    # Re-raised with the remedy in the message. The bare failure names
    # ``flask`` or ``werkzeug``, which tells an operator what is missing
    # but not that it is optional or how this package expects it to be
    # installed.
    raise ImportError(
        "%s -- rtengine's REST API needs Flask and Werkzeug, which ship as "
        "an optional extra: pip install 'packets[api]'. The extra is a "
        "floor rather than a pin (Flask >= 0.12), because the API is "
        "written to work with whatever the platform already has: 0.12.2 on "
        "the appliance, 2.0.3 as the last release supporting Python 3.6, "
        "3.x on a developer machine" % (exc,))

from packets.engine_common.api.app import (API_PREFIX, NotFound,
                                           PayloadTooLarge)
from packets.engine_common.api.auth import TokenAuth, Unauthorized
from packets.engine_common.api.bridge import (CANCELLED, UNKNOWN,
                                              BridgeTimeout, CommandBridge)
from packets.routing.rtengine.api.converters import CONVERTERS

__all__ = ['ApiServer', 'serve', 'create_app', 'load_spec', 'API_PREFIX',
           'SPEC_FILE', 'CommandBridge', 'BridgeTimeout', 'CANCELLED',
           'UNKNOWN', 'TokenAuth', 'Unauthorized', 'NotFound',
           'PayloadTooLarge']

#: rtengine's OpenAPI document, shipped beside this file.
SPEC_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         'openapi.json')


def load_spec(path=None):
    """Read and parse rtengine's OpenAPI document.

    :param path: the file, defaulting to :data:`SPEC_FILE`.
    :return: the parsed document.
    :raises EngineError: it cannot be read or parsed.
    """
    return _app.load_spec(path or SPEC_FILE)


def create_app(engine, bridge=None, api_config=None, spec_path=None,
               swagger_ui=None, name='rtengine'):
    """Build the Flask application for an rtengine engine.

    The shared factory (:func:`packets.engine_common.api.app.create_app`)
    with rtengine's blueprints, URL converters and OpenAPI document.

    :param engine: the engine to serve.
    :param bridge: a command bridge, or None to build one.
    :param api_config: the ``api`` configuration subtree; defaults to the
        engine's own.
    :param spec_path: an OpenAPI document to serve instead of
        :data:`SPEC_FILE`.
    :param swagger_ui: a directory holding a Swagger UI build to mount at
        ``/api/v1/docs``.
    :param name: the Flask application name.
    :return: the application.
    :raises ConfigError: the configuration cannot be served.
    """
    # Imported here: the blueprints import the shared app module for its
    # helpers, and this package's import must stay cheap.
    from packets.routing.rtengine.api import (routes_clear, routes_config,
                                              routes_plugins, routes_show)

    return _app.create_app(
        engine, bridge=bridge, api_config=api_config,
        spec_path=spec_path or SPEC_FILE, swagger_ui=swagger_ui, name=name,
        blueprints=(routes_plugins.blueprint, routes_config.blueprint,
                    routes_show.blueprint, routes_clear.blueprint),
        converters=CONVERTERS)


class ApiServer(_server.ApiServer):
    """Serves an rtengine engine's REST API on its own thread.

    The shared server (:class:`packets.engine_common.api.server.ApiServer`)
    building rtengine's application; it takes the same arguments.
    """

    def __init__(self, engine, **kwargs):
        kwargs.setdefault('app_factory', create_app)
        super(ApiServer, self).__init__(engine, **kwargs)


def serve(engine, api_config=None, bind=None, **kwargs):
    """Build and start an :class:`ApiServer`.

    :param engine: the engine to serve.
    :param api_config: the ``api`` configuration subtree.
    :param bind: override the configured ``host:port``.
    :param kwargs: passed to :class:`ApiServer`.
    :return: the started server.
    """
    return ApiServer(engine, api_config=api_config, bind=bind,
                     **kwargs).start()
