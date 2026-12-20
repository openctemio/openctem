### Added: review held sensor results and check the audit log's integrity in the web app

- Sensors has a Held results tab (sensors:write): reports a sensor sent without a job and the result policy held back. Open one to see its assets and findings, then Accept or Discard it.
- Settings > Scanning > Sensor job safety has a Sensor results section: hold results for review, and keep advisory evidence. Each switch saves at once; turning holding off asks first.
- The audit log has a Check integrity button for administrators: it walks the tamper-evident chain and lists any entry that was changed, removed or reordered.
- Docs: server/docs/architecture/sensor-result-binding.md
