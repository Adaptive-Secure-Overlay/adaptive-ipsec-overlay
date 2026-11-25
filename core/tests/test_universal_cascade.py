#!/usr/bin/env python3
import importlib
import pathlib
import sys
import unittest
from collections import deque


ROOT = pathlib.Path(__file__).resolve().parents[1]
OVERLAY = ROOT / "hybrid-overlay"
sys.path.insert(0, str(OVERLAY))

cascade = importlib.import_module("universal_cascade")


class SimulatedNetwork:
    def __init__(self, names, route_plan=None, clock=None, ttl=120.0):
        private_keys, public_keys = cascade.generate_identity_set(names)
        self.names = list(names)
        self.route_plan = dict(route_plan or {})
        self.clock = clock
        self.engines = {}
        self.events = []
        self.sent = []
        self.delivery_counter = 0

        def chooser(node, _purpose, candidates):
            preferred = self.route_plan.get(node)
            if preferred in candidates:
                return preferred
            return sorted(candidates)[0]

        for name in names:
            identity = cascade.CascadeIdentity.from_hex(
                name,
                private_keys[name],
                public_keys,
            )
            self.engines[name] = cascade.UniversalCascade(
                identity,
                names,
                max_hops=8,
                route_ttl_s=ttl,
                chooser=chooser,
                clock=clock,
            )

    def run_actions(self, origin, actions):
        queue = deque((origin, action) for action in actions)
        while queue:
            sender, action = queue.popleft()
            if isinstance(action, cascade.SendAction):
                self.delivery_counter += 1
                delivery_id = f"delivery-{self.delivery_counter}"
                self.sent.append((sender, action.peer, action.message_type, action.message))
                generated = self.engines[action.peer].receive(
                    sender,
                    action.message_type,
                    action.message,
                    delivery_id=delivery_id,
                )
                queue.extend((action.peer, item) for item in generated)
            else:
                self.events.append((sender, action))

    def start(self, hops, payload=b"initial", metadata=None):
        actions = self.engines["A"].start_route(
            "B",
            hops,
            payload,
            metadata or {"ike_src_ip": "192.0.2.10", "ike_dst_ip": "198.51.100.20"},
            first_hop="X1",
        )
        self.run_actions("A", actions)

    def delivered(self, node, direction):
        return [
            event
            for event_node, event in self.events
            if event_node == node
            and isinstance(event, cascade.DeliverAction)
            and event.direction == direction
        ]


class UniversalCascadeTests(unittest.TestCase):
    def test_h3_forward_reverse_and_subsequent_data(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "Noise"],
            route_plan={"X1": "X2", "X2": "X3"},
        )
        network.start(3, payload=b"ike-init")

        self.assertEqual([event.payload for event in network.delivered("B", "fwd")], [b"ike-init"])
        ready = [
            event for node, event in network.events
            if node == "A" and isinstance(event, cascade.RouteReadyAction)
        ]
        self.assertEqual(len(ready), 1)
        self.assertEqual(ready[0].hops, 3)

        forward = network.engines["A"].send_forward(
            "B",
            b"ike-auth",
            {"ike_src_ip": "192.0.2.10", "ike_dst_ip": "198.51.100.20"},
        )
        network.run_actions("A", forward)
        self.assertEqual(
            [event.payload for event in network.delivered("B", "fwd")],
            [b"ike-init", b"ike-auth"],
        )

        reverse = network.engines["B"].send_reverse(
            "A",
            b"ike-response",
            {"ike_src_ip": "198.51.100.20", "ike_dst_ip": "192.0.2.10"},
        )
        network.run_actions("B", reverse)
        self.assertEqual(
            [event.payload for event in network.delivered("A", "back")],
            [b"ike-response"],
        )

    def test_h2_h3_h4_are_generic_and_use_distinct_edge_handles(self):
        cases = {
            2: (["A", "B", "X1", "X2", "Noise"], {"X1": "X2"}, ["X1", "X2"]),
            3: (
                ["A", "B", "X1", "X2", "X3", "Noise"],
                {"X1": "X2", "X2": "X3"},
                ["X1", "X2", "X3"],
            ),
            4: (
                ["A", "B", "X1", "X2", "X3", "X4", "Noise"],
                {"X1": "X2", "X2": "X3", "X3": "X4"},
                ["X1", "X2", "X3", "X4"],
            ),
        }
        for hops, (names, plan, relays) in cases.items():
            with self.subTest(hops=hops):
                network = SimulatedNetwork(names, route_plan=plan)
                network.start(hops)
                self.assertEqual(len(network.delivered("B", "fwd")), 1)

                handles = []
                for relay in relays:
                    knowledge = network.engines[relay].relay_knowledge()
                    self.assertEqual(len(knowledge), 1)
                    handles.append(knowledge[0]["inbound_handle"])
                    handles.append(knowledge[0]["outbound_handle"])
                self.assertEqual(len(set(handles)), hops + 1)

    def test_endpoints_and_visited_relays_reject_build_without_revealing_reason(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "X4"],
            route_plan={"X1": "B", "X2": "A", "X3": "X1"},
        )
        network.start(4)

        self.assertEqual(len(network.delivered("B", "fwd")), 1)
        rejected = [
            (sender, receiver, message)
            for sender, receiver, message_type, message in network.sent
            if message_type == cascade.T_CASCADE_REJECT
        ]
        self.assertGreaterEqual(len(rejected), 3)
        for _sender, _receiver, message in rejected:
            self.assertEqual(set(message), {"v", "h", "expires_at"})

        active_relays = []
        for name in network.names:
            active_relays.extend(
                (name, item)
                for item in network.engines[name].relay_knowledge()
                if item["state"] == "active"
            )
        self.assertEqual(len(active_relays), 4)
        self.assertEqual(len({name for name, _item in active_relays}), 4)
        self.assertNotIn("A", {name for name, _item in active_relays})
        self.assertNotIn("B", {name for name, _item in active_relays})

    def test_no_intermediate_knows_both_endpoints(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "Noise"],
            route_plan={"X1": "X2", "X2": "X3"},
        )
        network.start(3)
        for relay in ("X1", "X2", "X3"):
            knowledge = network.engines[relay].relay_knowledge()
            self.assertEqual(len(knowledge), 1)
            visible_peers = {
                knowledge[0]["previous_peer"],
                knowledge[0]["next_peer"],
            }
            self.assertFalse({"A", "B"}.issubset(visible_peers))
            self.assertNotIn("source", knowledge[0])
            self.assertNotIn("destination", knowledge[0])

    def test_endpoint_and_ike_metadata_are_not_in_build_or_probe_wire(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "Noise"],
            route_plan={"X1": "X2", "X2": "X3"},
        )
        secret_ip = "203.0.113.77"
        network.start(3, metadata={"ike_dst_ip": secret_ip, "owner": "A-to-B-secret"})

        for _sender, _receiver, message_type, message in network.sent:
            if message_type not in (cascade.T_CASCADE_BUILD, cascade.T_CASCADE_PROBE):
                continue
            self.assertNotIn("source", message)
            self.assertNotIn("destination", message)
            rendered = cascade.jdump(message).decode("ascii")
            self.assertNotIn(secret_ip, rendered)
            self.assertNotIn("A-to-B-secret", rendered)

    def test_delivery_id_deduplicates_state_transition(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2"],
            route_plan={"X1": "X2"},
        )
        start = network.engines["A"].start_route("B", 2, b"payload", {}, first_hop="X1")
        build = start[0]
        first = network.engines["X1"].receive(
            "A", build.message_type, build.message, delivery_id="same-delivery"
        )
        duplicate = network.engines["X1"].receive(
            "A", build.message_type, build.message, delivery_id="same-delivery"
        )
        self.assertEqual(len(first), 1)
        self.assertEqual(duplicate, [])
        self.assertEqual(network.engines["X1"].local_counts()["relay_cells"], 1)

    def test_building_route_suppresses_initial_retransmit_but_queues_new_payload(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "Noise"],
            route_plan={"X1": "X2", "X2": "X3"},
        )
        start = network.engines["A"].start_route(
            "B", 3, b"ike-init", {}, first_hop="X1"
        )
        duplicate = network.engines["A"].send_forward("B", b"ike-init", {})
        queued_new = network.engines["A"].send_forward("B", b"ike-auth", {})
        self.assertEqual(duplicate, [])
        self.assertEqual(queued_new, [])

        network.run_actions("A", start)
        self.assertEqual(
            [event.payload for event in network.delivered("B", "fwd")],
            [b"ike-init", b"ike-auth"],
        )

    def test_source_rejects_unauthenticated_acceptance(self):
        network = SimulatedNetwork(["A", "B", "X1", "X2"])
        start = network.engines["A"].start_route(
            "B", 2, b"payload", {}, first_hop="X1"
        )
        build = start[0]
        forged = {
            "v": cascade.CASCADE_VERSION,
            "h": build.message["h"],
            "expires_at": build.message["expires_at"],
            "proof": {"seq": 0, "nonce": "00" * 12, "ct": "00" * 32},
        }
        with self.assertRaisesRegex(
            cascade.CascadeProtocolError,
            "cannot authenticate cascade data packet",
        ):
            network.engines["A"].receive(
                "X1",
                cascade.T_CASCADE_ACCEPT,
                forged,
                delivery_id="forged-accept",
            )

    def test_failed_first_hop_is_replaced_without_waiting_for_ttl(self):
        network = SimulatedNetwork(["A", "B", "X1", "X2", "X3"])
        start = network.engines["A"].start_route(
            "B", 2, b"ike-init", {}, first_hop="X1"
        )
        failed = start[0]
        recovery = network.engines["A"].handle_send_failure(
            "X1", failed.message_type, failed.message
        )

        self.assertEqual(len(recovery), 1)
        self.assertEqual(recovery[0].message_type, cascade.T_CASCADE_BUILD)
        self.assertNotEqual(recovery[0].peer, "X1")
        network.run_actions("A", recovery)
        self.assertEqual(len(network.delivered("B", "fwd")), 1)

    def test_failed_build_next_hop_is_reselected_locally(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "X4"],
            route_plan={"X1": "X2"},
        )
        start = network.engines["A"].start_route(
            "B", 2, b"ike-init", {}, first_hop="X1"
        )
        build_x2 = network.engines["X1"].receive(
            "A", start[0].message_type, start[0].message, delivery_id="build-x1"
        )[0]
        recovery = network.engines["X1"].handle_send_failure(
            "X2", build_x2.message_type, build_x2.message
        )

        self.assertEqual(len(recovery), 1)
        self.assertNotEqual(recovery[0].peer, "X2")
        network.run_actions("X1", recovery)
        self.assertEqual(len(network.delivered("B", "fwd")), 1)

    def test_active_data_failure_aborts_and_rebuilds_from_source_immediately(self):
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "X4", "Noise"],
            route_plan={"X1": "X2", "X2": "X3"},
        )
        network.start(3, payload=b"ike-init")
        forward = network.engines["A"].send_forward("B", b"ike-retry", {})[0]
        to_x2 = network.engines["X1"].receive(
            "A", forward.message_type, forward.message, delivery_id="data-x1"
        )[0]
        abort = network.engines["X1"].handle_send_failure(
            "X2", to_x2.message_type, to_x2.message
        )

        self.assertEqual(len(abort), 1)
        self.assertEqual(abort[0].message_type, cascade.T_CASCADE_ABORT)
        network.route_plan["X1"] = "X4"
        rebuild = network.engines["A"].receive(
            "X1", abort[0].message_type, abort[0].message, delivery_id="abort-a"
        )
        self.assertEqual(len(rebuild), 1)
        self.assertEqual(rebuild[0].message_type, cascade.T_CASCADE_BUILD)
        network.run_actions("A", rebuild)

        delivered = [event.payload for event in network.delivered("B", "fwd")]
        self.assertEqual(delivered, [b"ike-init", b"ike-retry"])
        ready = [
            event for node, event in network.events
            if node == "A" and isinstance(event, cascade.RouteReadyAction)
        ]
        self.assertEqual(len(ready), 2)
        self.assertNotEqual(ready[0].local_route_ref, ready[1].local_route_ref)

    def test_expired_state_is_removed_everywhere(self):
        now = [1000.0]
        network = SimulatedNetwork(
            ["A", "B", "X1", "X2", "X3", "Noise"],
            route_plan={"X1": "X2", "X2": "X3"},
            clock=lambda: now[0],
            ttl=10.0,
        )
        network.start(3)
        now[0] += 11.0
        for engine in network.engines.values():
            engine.cleanup()
            counts = engine.local_counts()
            self.assertEqual(counts["relay_cells"], 0)
            self.assertEqual(counts["source_routes"], 0)
            self.assertEqual(counts["endpoint_routes"], 0)

    def test_copy_budget_is_explicit_and_capped(self):
        self.assertEqual(cascade.calculate_copy_budget([2, 2, 1, 2]), 8)
        self.assertEqual(cascade.calculate_copy_budget([2, 2, 2, 2]), 16)
        with self.assertRaises(cascade.CascadeProtocolError):
            cascade.calculate_copy_budget([2, 2, 2, 2, 2], maximum=16)


if __name__ == "__main__":
    unittest.main(verbosity=2)
