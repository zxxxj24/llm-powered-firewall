# Phase-3 Zeek live-capture policy.
#
# Zeek is an analyser, not an inline IPS.  It reads a mirror/tap copy of the
# bridge traffic and emits JSON conn/dns/http/ssl logs for the event collector
# and the behaviour detector.

@load base/protocols/conn/main
@load base/protocols/dns/main
@load base/protocols/http/main
@load base/protocols/ssl/main

redef LogAscii::use_json = T;

# Adjust for the protected LAN.  These ranges make Zeek populate
# local_orig/local_resp, which the collector uses to label traffic direction.
redef Site::local_nets += {
    10.0.0.0/8,
    172.16.0.0/12,
    192.168.0.0/16
};

# Keep the active files stable during a lab run; production can lower this.
redef Log::default_rotation_interval = 24hr;
