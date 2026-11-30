####################################################
# LSrouter.py
# Name:
# HUID:
#####################################################
import heapq
import json
from router import Router
from packet import Packet


class LSrouter(Router):
    """Link-State routing implementation using reliable flooding and Dijkstra SPF."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)
        self.heartbeat_time = heartbeat_time
        self._last_beat = 0
        self._seq_counter = 0

        # port -> (neighbor_addr, link_cost)
        self._interfaces = {}
        # router_addr -> (seq_num, {neighbor_addr: link_cost})
        self._lsdb = {self.addr: (0, {})}
        # dest_addr -> egress_port
        self._fib = {}

    def handle_packet(self, port, packet):
        """Forward traceroute packets or process/flood incoming Link-State Packets."""
        if packet.is_traceroute:
            egress_port = self._fib.get(packet.dst_addr)
            if egress_port is not None:
                self.send(egress_port, packet)
            return

        if packet.is_routing:
            try:
                lsp = json.loads(packet.content)
                origin = lsp["src"]
                seq_num = int(lsp["sn"])
                adj_map = {nbr: int(w) for nbr, w in lsp["adj"].items()}
            except (ValueError, TypeError, KeyError):
                return

            if origin == self.addr:
                return

            current_entry = self._lsdb.get(origin)
            if current_entry is not None and seq_num <= current_entry[0]:
                return

            self._lsdb[origin] = (seq_num, adj_map)
            self._flood_packet(packet, exclude_port=port)
            self._rebuild_fib()

    def handle_new_link(self, port, endpoint, cost):
        """Record new direct link, increment sequence number, recompute SPF, and flood."""
        self._interfaces[port] = (endpoint, cost)
        self._refresh_own_lsp()

    def handle_remove_link(self, port):
        """Remove disconnected link, increment sequence number, recompute SPF, and flood."""
        if port in self._interfaces:
            del self._interfaces[port]
            self._refresh_own_lsp()

    def handle_time(self, time_ms):
        """Periodically re-advertise own link-state packet every heartbeat_time ms."""
        if time_ms - self._last_beat >= self.heartbeat_time:
            self._last_beat = time_ms
            self._advertise_own_lsp()

    def _refresh_own_lsp(self):
        """Update local topology record with a new sequence number and broadcast."""
        self._seq_counter += 1
        local_adj = {}
        for _, (peer, cost) in self._interfaces.items():
            if peer not in local_adj or cost < local_adj[peer]:
                local_adj[peer] = cost

        self._lsdb[self.addr] = (self._seq_counter, local_adj)
        self._rebuild_fib()
        self._advertise_own_lsp()

    def _advertise_own_lsp(self):
        """Originate and send this router's latest LSP across all active ports."""
        seq_num, local_adj = self._lsdb[self.addr]
        payload = json.dumps({
            "src": self.addr,
            "sn": seq_num,
            "adj": local_adj,
        })
        for port, (peer, _) in self._interfaces.items():
            pkt = Packet(Packet.ROUTING, self.addr, peer, payload)
            self.send(port, pkt)

    def _flood_packet(self, packet, exclude_port):
        """Relay a newly accepted LSP out all ports except the arrival port."""
        for port, (peer, _) in self._interfaces.items():
            if port != exclude_port:
                relay_pkt = Packet(
                    Packet.ROUTING,
                    packet.src_addr,
                    peer,
                    packet.content,
                )
                self.send(port, relay_pkt)

    def _rebuild_fib(self):
        """Compute shortest-path tree from self.addr via Dijkstra's algorithm."""
        graph = {node: dict(adj) for node, (_, adj) in self._lsdb.items()}

        best_dist = {self.addr: 0}
        first_hop = {}
        pq = [(0, self.addr)]

        while pq:
            curr_cost, u = heapq.heappop(pq)
            if curr_cost > best_dist.get(u, float("inf")):
                continue

            for v, weight in graph.get(u, {}).items():
                # Ignore one-sided stale edges between routers during transient link removal
                if v in graph and u not in graph[v]:
                    continue

                new_cost = curr_cost + weight
                if new_cost < best_dist.get(v, float("inf")):
                    best_dist[v] = new_cost
                    first_hop[v] = v if u == self.addr else first_hop[u]
                    heapq.heappush(pq, (new_cost, v))

        peer_to_port = {}
        for port, (peer, cost) in self._interfaces.items():
            if peer not in peer_to_port or cost < self._interfaces[peer_to_port][1]:
                peer_to_port[peer] = port

        new_fib = {}
        for dest, next_node in first_hop.items():
            if next_node in peer_to_port:
                new_fib[dest] = peer_to_port[next_node]

        self._fib = new_fib

    def __repr__(self):
        entries = ", ".join(f"{d}->p{p}" for d, p in sorted(self._fib.items()))
        return f"LSrouter({self.addr}) [{entries}]"