# Shared training data

Karamazov asks every user once whether they want to share training data. Nothing is sent until the user says yes, and the
answer can be changed at any time. The buttons for an invitation and for deleting send one short message each, without a report.
Everything goes over HTTPS to `training.sirkits.tech`, port 8443, a server of the maintainer (`SERVER` in
`daemon/karamazov-ml/training_share.py`), and to nobody else.

## What is in a report

The device model describes what each device did in ten minutes and in two hours with 25 numbers: connections, failed
connections, bytes up and down, how regular the contact was and so on. A report is one day of one router:

| Part | Content |
|---|---|
| Rows | At most 128: the 64 that surprised the model most and 64 drawn at random. Each has the 25 numbers as measured and against the device's own past, one byte each |
| Label of a row | None, a rule fired, marked as a false alarm, confirmed as an attack |
| Rule counts | How often each rule fired, was told, marked or led to a block |
| Router | Version, platform, rough sizes of memory, devices and days learned, test group 0 to 9 |

It has no address, name, domain, port, time or text. The layout has no place for them: every field is a number of fixed size,
and the server refuses anything else. A report has at most about 7.8 kB. It leaves three days later, so that marks can be included, once a day at a random time.

In front of the report stand a random router number, a secret that proves later messages come from the same router, and a counter of the
messages. Number and secret are made for this purpose and replaced after about half a year. A router with an invitation keeps them.
The test group is drawn once and stays. The preview shows everything except the secret and the counter.
The connection itself shows the server your internet address. The server uses it for its limits, in memory, and stores it nowhere.
What it does store: the reports with the day they came, and for each router the number, a fingerprint of the secret, the counter, the day
of the first message, the hour of the last report and whether it was invited.

## Your choices

| | OPNsense | OpenWrt |
|---|---|---|
| Say yes or no | Settings, General | Services, Karamazov, Settings, Training data |
| See the next report, with the router number | Dashboard, Shared training data | the same tab, or `karamazov training preview` |
| Delete what was sent | Dashboard, Shared training data | the same tab, or `karamazov training delete` |
| Use an invitation | Dashboard, Shared training data | the same tab, or `karamazov training join CODE` |

On OpenWrt the page waits 15 seconds for the server and then says that it has not answered yet; the request goes on, and pressing the button
again tells whether it worked.

The server deletes the reports of the router within two days. When unusually many routers ask within a week, the maintainer first checks
that nobody else sent these requests; this takes 14 days at most. Without a request, reports are deleted after a year, and so is what is stored about a router that was
not heard of for a year. Of a deleted router only the number, the day of the deletion and whether there were rows of it are kept, for about 400 days, so that
its rows are removed from every copy too. The maintainer's copy, and the training data made from it, follow with the next fetch.
A model that was already trained is not changed by a deletion. Your router starts with a new number, and an invitation is given up.
If the server does not confirm the deletion, Karamazov says so, and you can ask again.

Questions about this data: [morphingbiscuit-byte on GitHub](https://github.com/morphingbiscuit-byte), who runs the receiver. Issues there are public, so leave out addresses and names.

## Why false data does little harm

Anyone can run the program, change it and send invented numbers, so nothing here relies on a report being true.

- Reports are sorted. **Known** routers were invited by the maintainer. **Open** ones are everyone else after 30 days.
  **Held back** are new routers, rows whose numbers contradict each other and copies of another router's rows.
- Every router counts the same, however much it sends. An address range can start three new routers a day, and
  the many ranges of one owner 50.
- Two models are trained, one on known routers only. A shared model may quiet a weak notice only when both call it ordinary. False data can bring
  notices back but cannot take one away.
- Marks "false alarm" from open routers teach nothing. A row where a rule fired and nobody answered counts as unknown.
- The routers of two test groups are never trained on. A model is not released if it notices less there, or if too little could be tested.
- Reports are data only. Nothing in them is run, and the server answers with a status code only, so it cannot tell a router to do anything.

Someone who is invited and lies can still harm the first model. Invite only people you know.
The shared models are not part of Karamazov yet; this version only collects.

## For the maintainer

`training-server/` has the receiver (Go, no other packages) and the tools. See [its guide](../training-server/README.md).
