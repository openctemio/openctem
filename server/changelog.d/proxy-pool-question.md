### Added: the console asks where a proxy pool leads

- A new proxy pool, and a pool a sensor uses for the first time, ask "Where does this proxy lead?": out to the internet (public addresses only) or into your network (every address). Nothing is chosen for you. The dialog shows the addresses the proxies and the sensor were seen to use.
- **Upgrade note:** a pool that sensors already use keeps carrying every target, internal ones too, until somebody answers. Its question is on the Proxies page and on the sensor.
- Docs: server/docs/architecture/sensor-proxies.md
