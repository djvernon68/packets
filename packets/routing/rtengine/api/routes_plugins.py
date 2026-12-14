# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""rtengine's own engine endpoint: the registered protocol plugins.

The rest of ``/engine/*`` is shared by every engine and lives in
:mod:`packets.engine_common.api.routes_engine`. Plugins are rtengine's
alone, so this one is here.
"""

from flask import Blueprint

from packets.engine_common.api.app import bridge, engine, json_response

blueprint = Blueprint('rtengine_plugins', __name__)


@blueprint.route('/engine/plugins', methods=['GET'])
def plugins():
    """The registered protocol plugins and the families they carry."""
    # The engine is an argument rather than something the callable looks
    # up, because this runs on the loop thread where Flask's globals do
    # not exist. See the rule in bridge.py: it is the one mistake in
    # this package that a developer's Flask 3 forgives and the
    # appliance's Flask 0.12 does not.
    def collect(eng):
        found = []
        for plugin in eng.plugins():
            found.append({
                'name': plugin.name,
                'afi_safi': [list(pair) for pair in plugin.afi_safi()],
                'admin_distance': dict(plugin.admin_distance or {}),
                'config_section': '.'.join(plugin.config_section or ()),
            })
        return {'plugins': found}

    return json_response(bridge().call(collect, engine()))
