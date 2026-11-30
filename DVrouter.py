####################################################
# DVrouter.py
# Name:
# HUID:
#####################################################

import json
from router import Router
from packet import Packet


class DVrouter(Router):
    """Distance-Vector routing implementation with Poison Reverse."""

    COST_LIMIT = 16

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)
        self.heartbeat_time = heartbeat_time
        self._last_beat = 0

        # port -> (neighbor_addr, link_cost)
        self._interfaces = {}
        # neighbor_addr -> {dest_addr: advertised_cost}
        self._neighbor_tables = {}
        # dest_addr -> (best_cost, egress_port)
        self._rib = {self.addr: (0, None)}

    def handle_packet(self, port, packet):
        """Process incoming traceroute or distance-vector routing packets."""
        if packet.is_traceroute:
            route_entry = self._rib.get(packet.dst_addr)
            if route_entry is not None:
                best_cost, egress_port = route_entry
                if egress_port is not None and best_cost < self.COST_LIMIT:
                    self.send(egress_port, packet)
            return

        if packet.is_routing:
            if port not in self._interfaces:
                return
            sender_addr, _ = self._interfaces[port]
            try:
                vector_data = json.loads(packet.content)
            except (ValueError, TypeError):
                return

            self._neighbor_tables[sender_addr] = {
                dst: int(cost) for dst, cost in vector_data.items()
            }
            if self._recalculate_rib():
                self._broadcast_vectors()

    def handle_new_link(self, port, endpoint, cost):
        """Register a newly attached link and propagate updated vectors."""
        self._interfaces[port] = (endpoint, cost)
        self._recalculate_rib()
        self._broadcast_vectors()

    def handle_remove_link(self, port):
        """Remove disconnected link, purge stale neighbor table, and recompute."""
        removed = self._interfaces.pop(port, None)
        if removed is None:
            return

        old_peer, _ = removed
        still_connected = any(peer == old_peer for peer, _ in self._interfaces.values())
        if not still_connected:
            self._neighbor_tables.pop(old_peer, None)

        if self._recalculate_rib():
            self._broadcast_vectors()

    def handle_time(self, time_ms):
        """Periodically broadcast distance vectors every heartbeat_time ms."""
        if time_ms - self._last_beat >= self.heartbeat_time:
            self._last_beat = time_ms
            self._broadcast_vectors()

    def _recalculate_rib(self):
        """Run Bellman-Ford update across active interfaces. Returns True if RIB changed."""
        candidate_dests = {self.addr}
        for peer, _ in self._interfaces.values():
            candidate_dests.add(peer)
        for table in self._neighbor_tables.values():
            candidate_dests.update(table.keys())

        updated_rib = {self.addr: (0, None)}

        for dest in candidate_dests:
            if dest == self.addr:
                continue

            min_cost = self.COST_LIMIT
            chosen_port = None

            for port, (peer, link_cost) in self._interfaces.items():
                if peer == dest:
                    total_cost = link_cost
                else:
                    peer_dist = self._neighbor_tables.get(peer, {}).get(dest, self.COST_LIMIT)
                    total_cost = link_cost + peer_dist

                if total_cost < min_cost:
                    min_cost = total_cost
                    chosen_port = port

            if chosen_port is not None and min_cost < self.COST_LIMIT:
                updated_rib[dest] = (min_cost, chosen_port)

        if updated_rib != self._rib:
            self._rib = updated_rib
            return True
        return False

    def _broadcast_vectors(self):
        """Send tailored distance vectors to each neighbor using Poison Reverse."""
        for port, (peer, _) in self._interfaces.items():
            payload_dict = {}
            for dest, (cost, egress_port) in self._rib.items():
                if egress_port == port and dest != peer:
                    payload_dict[dest] = self.COST_LIMIT
                else:
                    payload_dict[dest] = cost

            encoded = json.dumps(payload_dict)
            pkt = Packet(Packet.ROUTING, self.addr, peer, encoded)
            self.send(port, pkt)

    def __repr__(self):
        routes = ", ".join(f"{d}:c={c}@p{p}" for d, (c, p) in sorted(self._rib.items()))
        return f"DVrouter({self.addr}) [{routes}]"