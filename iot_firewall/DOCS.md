# IoT Firewall

Keeps the WiFi of the "Hass.io Access Point" app offline and lets single
devices out with a button.

## What is allowed

| From the IoT WiFi | |
|---|---|
| Home Assistant, DNS and other services on the Pi | yes |
| Internet time (UDP port 123) | yes, can be turned off |
| Internet | only devices switched on in the app's page |
| Home network (private addresses) | never |

## Setup

1. In the access point app, turn **Enable Internet Access** off. Then nothing
   gets out, even when this app isn't running.
2. Start this app and open its page. Every device on the IoT WiFi shows up by
   itself. New devices have no internet.
3. Use the switch to allow a device permanently, or **30 Min.** for a while, for
   example for a firmware update. Tap a name to change it.

Devices are recognised by their MAC address. Temporary permissions end when the
app restarts.
