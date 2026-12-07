Hi Keith, thanks for filling up the Excel! Could you update the ticket as below and attach the final Excel to it?

Permit 1 (PROD discovery)
Source: 100.75.131.20, 100.75.131.21
Destination: PRD ranges as per attached Excel (PRD tab)
Port: TCP 135, 445, 49152-65535, 22 / UDP 161

Permit 2 (NON-PROD discovery)
Source: 100.75.131.26, 100.75.131.27
Destination: NON-PRD ranges as per attached Excel (NON-PRD tab)
Port: TCP 135, 445, 49152-65535, 22 / UDP 161

Permit 3 (RDP from jumphost)
Source: 192.168.150.61, .62, .196, .197 (iaadmin10-13)
Destination: 100.75.131.20, .21, .26, .27
Port: TCP 3389

Also please change .27 to MID Server UAT02. Thanks!
