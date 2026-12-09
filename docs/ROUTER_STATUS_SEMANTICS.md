# Router status semantics

The Fleet dashboard's **Online** status means a router-scoped, authenticated HTTPS heartbeat reached HotBando within the five-minute heartbeat freshness window. **Offline** means a heartbeat was previously recorded but is now stale. **Unknown** means no heartbeat has been recorded or live status could not be read.

This confirms the router can reach HotBando over HTTPS. It does not prove general internet access for Wi-Fi clients, a working WireGuard tunnel, RouterOS API reachability, captive-portal login, or customer service readiness. The dashboard reports WireGuard and provisioning status separately. A heartbeat by itself never promotes setup to configured or production-ready.
