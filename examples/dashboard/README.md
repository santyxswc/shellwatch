# A dashboard for the alerts

An example of what can be done with [the lines that the sensor writes](../../docs/alerts.md): Vector reads them, Loki keeps them and Grafana shows them.

![The dashboard, with two reverse shells that were detected](screenshot.png)

```console
$ cd examples/dashboard
$ docker compose up -d
```

It starts with [`sample.jsonl`](sample.jsonl), the output of a session in a virtual machine: two reverse shells, one connected directly and one through another program, among a few thousand ordinary processes. [Open it at the time of that session](http://127.0.0.1:3300/d/shellwatch?from=1798134745000&to=1798134785000&var-window=5s).

With your own alerts, give it a file that the sensor writes to:

```console
$ journalctl -u shellwatch -o cat -f > alerts.json &
$ SHELLWATCH_ALERTS=./alerts.json docker compose up -d
```

- **Look at the events lost before the alerts.** If the sensor lost events, no alert does not mean that nothing happened.
- **"Rate over"** has to be at least twice the interval of `-metrics`, which is five minutes in the service. A rate needs two reports.
- Only this machine can open it, on port 3300 (`PORT` changes it), and there is no login. Anybody who can log in to this machine can read the alerts, and those have the arguments of programs. Do not open it to a network as it is.
- What is stored is lost when the containers are removed: `docker compose down`.
