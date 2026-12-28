# Port 443 Forwarder for Home Assistant

Home Assistant app that forwards TCP port 443 to the Roborock Local Server app
(port 555). The robot's camera only accepts a server address of up to 15
characters, which leaves no room for a port number, so it has to be reachable
on the default port 443.
