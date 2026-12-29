# Direct-directory network diagnostics

The desktop directory viewer displays the time to refresh the authenticated
device list. Each online remote device has a Diagnostics button. Choose an
advertised service and click Run test. A fresh lookup identifies the service
port and eligible direct candidates using the normal route policy. The test
tries at most four candidates and measures five TCP connection attempts
against the first reachable candidate (including the selection attempt).
It never launches the remote-control application.

Results distinguish directory lookup, address family, candidate scope, TCP
connection setup time (min/median/max/spread) and connection success rate.
These are not RTT, UDP packet loss or available bandwidth. Actual throughput
and packet loss require explicitly authorized peer-side measurement and
are not inferred. No background remote traffic, relay, route modification
or credential logging is added. Closing the dialog cancels subsequent attempts;
an in-progress bounded socket call may finish.
