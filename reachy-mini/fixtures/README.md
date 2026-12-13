# Reachy Mini fixtures

Recorded from a Reachy Mini Wireless (daemon 1.16.0) with read-only GET requests
to the four status routes. Identity and camera fields (`robot_name`, `wlan_ip`,
`hardware_id`, `face_target`, control-loop values, `last_alive`) are replaced
with synthetic values. The keys stay so that the tests prove the model drops
them. `current-app-status-running.json` is synthetic, built from the daemon
OpenAPI `AppStatus` schema. `openapi-1.16.0.json` is the daemon's own
`GET /openapi.json`, key-sorted.
