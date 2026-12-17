### Behaviour change: the host policy the console renders lets custom templates follow the platform

- The sensor host policy rendered on Sensors > Install (and the example
  `deploy/sensor/sensor-policy.example.yaml`) now sets
  `allow_custom_templates: true` instead of `false`, so a host installed
  with it no longer refuses the organization's own custom templates once
  the organization allows them. The sensor reads an absent
  `allow_custom_templates` as false, so the line is written out with a
  comment: set it to `false` to never run custom templates on that host.
- Unchanged: the platform sends custom templates only when the organization
  turned them on, every template must be named in the job the platform
  signed (or, on a sensor without signed jobs, signed with the key in
  `SENSOR_TEMPLATE_SIGNING_KEYS`), and the sensor's own content check still
  refuses a template that could run code on the host. The shared relay's
  policy, which runs no scan at all, still sets it false.
- The console help for a sensor without a local policy no longer says
  `SENSOR_TEMPLATE_SIGNING_KEYS` is always needed: a sensor with signed jobs
  verifies templates without it.
- **Upgrade note:** policy files already installed on hosts are not
  changed; a host keeps refusing custom templates until its file says
  `allow_custom_templates: true` (render it again from Sensors > Install, or
  edit the line). To keep a host closed to them, leave or set it to `false`.
- Docs: server/deploy/sensor/sensor-policy.example.yaml
