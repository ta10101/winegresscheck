# WinEgressCheck

Local, defensive Windows firewall and egress tester. It checks that **your own, explicitly allowlisted**
endpoints are reachable (or blocked) as expected, and compares outbound Windows Firewall rules
against a baseline (read-only).

> Safety boundary: every target must be in the policy allowlist. No scanning of third parties,
> no broad public ranges (max /24 IPv4, /64 IPv6), and no changes to Windows Firewall.

## Install

```powershell
py -m pip install -e .[dev]
```

## Usage

```powershell
py -m winegresscheck --init                      # interactive setup -> policy.yaml
py -m winegresscheck --config policy.yaml        # run default plan
py -m winegresscheck --config policy.yaml --json --probe 127.0.0.1:80 --dns example.com
py -m winegresscheck --config policy.yaml --baseline baseline.json
```

Exit codes: `0` OK, `1` deviation, `2` error. See `policy.example.yaml`.

## Language

Output follows the OS UI language (Danish on Danish Windows, otherwise English).
Override with `WINEGRESSCHECK_LANG=da` or `WINEGRESSCHECK_LANG=en`.

## Tests

```powershell
py -m pytest -q
```

All tests run offline; network and PowerShell calls are mocked.

## License

[MIT](LICENSE)
