# Port 443 Forwarder for Home Assistant

Home Assistant app that forwards TCP port 443 to the Roborock Local Server app
(port 555). The robot's camera only accepts a server address of up to 15
characters, which leaves no room for a port number, so it has to be reachable
on the default port 443.

## IoT Firewall

Second app in this repository. Keeps the WiFi of the "Hass.io Access Point" app
offline, lets internet time through and gives every device its own internet
button. See [its documentation](iot_firewall/DOCS.md).
