# Endpoint collectors

Use only authorized sources. Keep existing device state, masking keys and credentials on their original hosts.

- **Windows** · Copy [collector.py](collector.py) alone. Follow [Windows setup](../docs/operations.md#windows-live-telemetry) for enrollment, permissions and operation.
- **Linux and web logs** · Copy [log_shipper.py](log_shipper.py) and [collector.py](collector.py) into the same directory. Follow [file source setup](../docs/operations.md#connect-authorized-log-files) for masking, authentication and checkpoints.

Run the guide's commands from the directory containing the copied files. Both scripts use the Python standard library. Their filenames and CLI options are unchanged. Existing endpoint installations need no changes for this repository move.
