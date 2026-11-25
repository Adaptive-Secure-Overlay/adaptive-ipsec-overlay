#!/usr/bin/env python3
import importlib
import pathlib
import sys
import threading
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]
OVERLAY = ROOT / "hybrid-overlay"
sys.path.insert(0, str(OVERLAY))

node_daemon = importlib.import_module("node_daemon")
protocol = importlib.import_module("protocol")


def ike_packet(response=False):
    payload = bytearray(28)
    payload[0] = 1
    payload[19] = 0x20 if response else 0x08
    return bytes(payload)


def bare_daemon():
    daemon = object.__new__(node_daemon.NodeDaemon)
    daemon.name = "User1"
    daemon.logger = mock.Mock()
    daemon.cascade = mock.Mock()
    daemon.cascade.relay_knowledge.return_value = []
    daemon.cascade_data_plane = None
    daemon._dispatch_cascade_actions = mock.Mock()
    daemon.lock = threading.RLock()
    daemon.sessions = {}
    return daemon


class UniversalCascadeDaemonTests(unittest.TestCase):
    def test_ip_data_builds_or_reuses_directional_cascade_state(self):
        cases = (
            ("source", True, False, "send_forward", "fwd"),
            ("endpoint", False, True, "send_reverse", "back"),
            ("new", False, False, "start_route", "build"),
        )
        for label, has_source, has_endpoint, expected_method, _direction in cases:
            with self.subTest(label=label):
                daemon = bare_daemon()
                daemon.cascade.has_source_route.return_value = has_source
                daemon.cascade.has_endpoint_route.return_value = has_endpoint
                getattr(daemon.cascade, expected_method).return_value = [
                    mock.sentinel.action
                ]

                with mock.patch.multiple(
                    node_daemon,
                    IKE_CASCADE_HOPS=4,
                    IKE_CASCADE_FIRST_HOP="User2",
                ):
                    handled = daemon._send_ip_via_cascade(
                        "User5",
                        b"framed-ip",
                        {"kind": "ip_data_v1", "ip_version": 4},
                    )

                self.assertTrue(handled)
                method = getattr(daemon.cascade, expected_method)
                method.assert_called_once()
                if expected_method == "start_route":
                    kwargs = method.call_args.kwargs
                    self.assertEqual(kwargs["destination"], "User5")
                    self.assertEqual(kwargs["hops"], 4)
                    self.assertEqual(kwargs["first_hop"], "User2")
                daemon._dispatch_cascade_actions.assert_called_once_with(
                    [mock.sentinel.action]
                )

    def test_ip_data_terminal_delivery_never_enters_strongswan(self):
        daemon = bare_daemon()
        daemon._dispatch_cascade_actions = (
            node_daemon.NodeDaemon._dispatch_cascade_actions.__get__(
                daemon, node_daemon.NodeDaemon
            )
        )
        daemon.cascade_data_plane = mock.Mock()
        daemon.deliver_ike_to_local_strongswan = mock.Mock()
        action = node_daemon.CascadeDeliverAction(
            direction="fwd",
            remote_peer="User2",
            payload=b"framed-ip",
            metadata={"kind": "ip_data_v1"},
            local_route_ref="route-ref",
        )

        daemon._dispatch_cascade_actions([action])

        daemon.cascade_data_plane.inject_from_cascade.assert_called_once_with(
            "User2", b"framed-ip", {"kind": "ip_data_v1"}
        )
        daemon.deliver_ike_to_local_strongswan.assert_not_called()

    def test_ike_terminal_delivery_keeps_existing_adapter(self):
        daemon = bare_daemon()
        daemon._dispatch_cascade_actions = (
            node_daemon.NodeDaemon._dispatch_cascade_actions.__get__(
                daemon, node_daemon.NodeDaemon
            )
        )
        daemon.cascade_data_plane = mock.Mock()
        daemon.deliver_ike_to_local_strongswan = mock.Mock()
        action = node_daemon.CascadeDeliverAction(
            direction="fwd",
            remote_peer="User2",
            payload=b"ike",
            metadata={"kind": "ike"},
            local_route_ref="route-ref",
        )

        daemon._dispatch_cascade_actions([action])

        daemon.deliver_ike_to_local_strongswan.assert_called_once_with(
            b"ike", {"kind": "ike"}
        )
        daemon.cascade_data_plane.inject_from_cascade.assert_not_called()

    def test_first_request_builds_configured_hop_route(self):
        daemon = bare_daemon()
        daemon.cascade.has_source_route.return_value = False
        daemon.cascade.start_route.return_value = [mock.sentinel.build]

        with mock.patch.multiple(
            node_daemon,
            IKE_CASCADE_HOPS=4,
            IKE_CASCADE_FIRST_HOP="User2",
        ):
            handled = daemon._send_ike_via_cascade(
                "User5", "192.0.2.10", 500, "198.51.100.20", 500,
                ike_packet(response=False), 500,
            )

        self.assertTrue(handled)
        daemon.cascade.start_route.assert_called_once()
        kwargs = daemon.cascade.start_route.call_args.kwargs
        self.assertEqual(kwargs["destination"], "User5")
        self.assertEqual(kwargs["hops"], 4)
        self.assertEqual(kwargs["first_hop"], "User2")
        self.assertEqual(kwargs["metadata"]["ike_src_ip"], "192.0.2.10")
        daemon._dispatch_cascade_actions.assert_called_once_with([mock.sentinel.build])

    def test_later_request_uses_existing_source_route(self):
        daemon = bare_daemon()
        daemon.cascade.has_source_route.return_value = True
        daemon.cascade.send_forward.return_value = [mock.sentinel.forward]

        daemon._send_ike_via_cascade(
            "User5", "192.0.2.10", 500, "198.51.100.20", 500,
            ike_packet(response=False), 500,
        )

        daemon.cascade.send_forward.assert_called_once()
        daemon.cascade.start_route.assert_not_called()
        daemon._dispatch_cascade_actions.assert_called_once_with([mock.sentinel.forward])

    def test_response_uses_endpoint_reverse_state(self):
        daemon = bare_daemon()
        daemon.cascade.has_endpoint_route.return_value = True
        daemon.cascade.send_reverse.return_value = [mock.sentinel.reverse]

        daemon._send_ike_via_cascade(
            "User5", "198.51.100.20", 500, "192.0.2.10", 500,
            ike_packet(response=True), 500,
        )

        daemon.cascade.send_reverse.assert_called_once()
        daemon.cascade.send_forward.assert_not_called()
        daemon._dispatch_cascade_actions.assert_called_once_with([mock.sentinel.reverse])

    def test_missing_reverse_state_does_not_privacy_downgrade(self):
        daemon = bare_daemon()
        daemon.cascade.has_endpoint_route.return_value = False

        with self.assertRaisesRegex(RuntimeError, "no universal cascade reverse route"):
            daemon._send_ike_via_cascade(
                "User5", "198.51.100.20", 500, "192.0.2.10", 500,
                ike_packet(response=True), 500,
            )

    def test_cascade_messages_are_acked_before_state_processing(self):
        daemon = bare_daemon()
        daemon._send_mcc_ack = mock.Mock()
        daemon.cascade.receive.return_value = []
        message = {
            "v": 1,
            "h": "ab" * 16,
            "expires_at": 9999999999.0,
        }

        daemon.handle_CASCADE(
            "User2",
            protocol.T_CASCADE_ACCEPT,
            protocol.jdump(message),
            {"delivery_id": "delivery-1"},
        )

        daemon._send_mcc_ack.assert_called_once_with(
            "User2",
            protocol.T_CASCADE_ACCEPT,
            "delivery-1",
            conn_id="ab" * 16,
        )
        daemon.cascade.receive.assert_called_once_with(
            "User2",
            protocol.T_CASCADE_ACCEPT,
            message,
            delivery_id="delivery-1",
        )

    def test_all_cascade_messages_use_reliable_hop_transport(self):
        daemon = bare_daemon()
        for message_type in (
            protocol.T_CASCADE_BUILD,
            protocol.T_CASCADE_REJECT,
            protocol.T_CASCADE_ABORT,
            protocol.T_CASCADE_PROBE,
            protocol.T_CASCADE_ACCEPT,
            protocol.T_CASCADE_DATA,
            protocol.T_CASCADE_BACK,
            protocol.T_CASCADE_CLOSE,
        ):
            with self.subTest(message_type=message_type):
                self.assertTrue(daemon._mcc_ack_enabled(message_type))

    def test_transport_failure_is_reported_to_cascade_and_peer_is_cooled(self):
        daemon = bare_daemon()
        daemon.ensure_session = mock.Mock(return_value=False)
        daemon._mark_route_peer_bad = mock.Mock()
        daemon.cascade.handle_send_failure.return_value = [mock.sentinel.recovery]
        action = node_daemon.CascadeSendAction(
            "User2",
            protocol.T_CASCADE_BUILD,
            {"v": 1, "h": "ab" * 16, "expires_at": 9999999999.0},
        )

        daemon._send_cascade_action(action)

        daemon._mark_route_peer_bad.assert_called_once()
        daemon.cascade.handle_send_failure.assert_called_once_with(
            "User2", action.message_type, action.message
        )
        daemon._dispatch_cascade_actions.assert_called_once_with([mock.sentinel.recovery])

    def test_missing_ack_invalidates_stale_session_before_recovery(self):
        daemon = bare_daemon()
        daemon.sessions["User2"] = mock.sentinel.session
        daemon._link_send_mcc_reliable = mock.Mock(return_value=False)
        daemon._mark_route_peer_bad = mock.Mock()
        daemon.cascade.handle_send_failure.return_value = []
        action = node_daemon.CascadeSendAction(
            "User2",
            protocol.T_CASCADE_DATA,
            {"v": 1, "h": "cd" * 16, "expires_at": 9999999999.0},
        )

        daemon._send_cascade_action(action)

        self.assertNotIn("User2", daemon.sessions)
        daemon._link_send_mcc_reliable.assert_called_once()
        kwargs = daemon._link_send_mcc_reliable.call_args.kwargs
        self.assertTrue(kwargs["wait_ack"])
        self.assertFalse(kwargs["allow_late_retry"])
        daemon.cascade.handle_send_failure.assert_called_once()

    def test_reliable_retry_reestablishes_session_after_peer_reset(self):
        daemon = bare_daemon()
        daemon.sessions["User2"] = mock.sentinel.stale_session
        daemon.mcc_ack_ev = {}
        daemon.mcc_ack_data = {}
        daemon._mcc_delivery_id = mock.Mock(return_value="delivery-1")
        daemon._mcc_ack_key = mock.Mock(return_value=("User2", "TYPE", "delivery-1"))
        daemon.link_send = mock.Mock()

        def reconnect(peer, reason=""):
            daemon.sessions[peer] = mock.sentinel.new_session
            return True

        daemon.ensure_session = mock.Mock(side_effect=reconnect)

        class ResetThenAck:
            def __init__(self):
                self.calls = 0

            def wait(self, _timeout):
                self.calls += 1
                if self.calls == 1:
                    daemon.sessions.pop("User2", None)
                    return False
                return True

        event = ResetThenAck()
        with mock.patch.object(node_daemon.threading, "Event", return_value=event), mock.patch.multiple(
            node_daemon,
            IKE_MCC_LINK_RETRIES=2,
            IKE_MCC_LINK_ACK_TIMEOUT_S=0.05,
        ):
            delivered = daemon._link_send_mcc_with_ack(
                "User2",
                protocol.T_CASCADE_BUILD,
                b"payload",
                {},
                "cascade test",
                allow_late_retry=False,
            )

        self.assertTrue(delivered)
        self.assertEqual(daemon.link_send.call_count, 2)
        daemon.ensure_session.assert_called_once()
        self.assertIs(daemon.sessions["User2"], mock.sentinel.new_session)


if __name__ == "__main__":
    unittest.main(verbosity=2)
