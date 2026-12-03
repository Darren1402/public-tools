Permit 1 (PROD discovery)
Source: 100.75.131.20, 100.75.131.21 (MID PRD01, PRD02)
Destination: PROD VNet ranges only
Port: TCP 135, 445, 49152-65535, 22 / UDP 161

Permit 2 (NON-PROD discovery)
Source: 100.75.131.26, 100.75.131.27 (MID UAT01, UAT02)
Destination: NON-PROD VNet ranges only
Port: same as permit 1

Permit 3 (RDP from jumphost)
Source: 192.168.150.61, .62, .196, .197 (iaadmin10-13)
Destination: 100.75.131.20, .21, .26, .27
Port: TCP 3389

For permit 1 and 2, the current /16s mix PROD and NON-PROD (e.g. 192.168.0.0/16 has both), so we'll need the actual PROD and NON-PROD ranges listed separately. Could you check with Sudarman on that?
