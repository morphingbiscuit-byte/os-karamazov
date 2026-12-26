# Receiver for shared training data

What users share, and why false data does little harm: [docs/TRAINING-DATA.md](../docs/TRAINING-DATA.md).

## Set up

You need a small server with Debian or Ubuntu (1 GB of memory is enough) and a domain name that points to it.

```sh
CGO_ENABLED=0 GOOS=linux go build -trimpath -o training-server .     # on your own computer; GOARCH=arm64 for an ARM server
scp training-server setup.sh root@SERVER:
ssh root@SERVER sh setup.sh training.example.org
```

If port 443 is taken on the server, add another one after the domain, for example `8443`. Port 80 must be free.
The script installs Caddy, which gets the certificate, the receiver and a job that runs every night. The receiver cannot read or change what the
nightly job has stored. It can only pass on deletions, and when many come at once they wait for you (see below). Then put `https://training.example.org/v1` into `SERVER` in `daemon/karamazov-ml/training_share.py` and release.

## Use

```sh
ssh root@SERVER training-server invite -data /var/lib/karamazov-training    # a code for one router of someone you know
sh fetch.sh root@SERVER data                                               # copy new days, apply deletions
python3 prepare.py data sorted                                              # needs numpy
python3 train.py sorted                                                     # needs scikit-learn
```

Fetch at least once a week, because deletions reach your copy only then. A fetch that removes rows also removes what `prepare.py` wrote
(`known.npz`, `open.npz`, `summary.json`), so run `prepare.py` again. It notes its folders in `data/.sets`; copies that you make yourself
are yours to delete. Never train on the server.

`prepare.py` prints which routers are held back and why, and in how many networks each rule fired or was marked as false.
`train.py` prints `"ship": true` only when all of its tests passed. It needs at least 10 known routers and 30 in all, and confirmed attacks in the
test groups 0 and 1, so run attack tests in your own networks and confirm them.

The receiver takes at most 64 MB a day, which is 23 GB in a year, and stops taking reports when less than 1 GB of the disk is free.

## When many routers ask for deletion

Someone who broke into the receiver could ask for the deletion of every router. So when more than five routers, and more than a tenth of
all, ask within a week, the nightly job keeps their rows, says `DELETIONS HELD` and ends as failed. `fetch.sh` says so too. Look at it soon,
because real requests wait as well. After 14 days the server applies them by itself:

```sh
systemctl status training-nightly; journalctl -u training-nightly -u training-receive     # on the server
runuser -u training-archive -- training-server nightly -data /var/lib/karamazov-training -confirm-deletions
```

Your own copy has the same limit for one fetch: `sh fetch.sh root@SERVER data --confirm-deletions`.

## Update a receiver that is running

Routers with 2.7.0 and newer ones work with both the old and the new receiver, so the order does not matter. On your computer:

```sh
CGO_ENABLED=0 GOOS=linux go build -trimpath -o training-server .
scp training-server setup.sh root@SERVER:
ssh root@SERVER cp -a /var/lib/karamazov-training/state /root/karamazov-state-before
ssh root@SERVER sh setup.sh training.example.org                 # the same domain; the port is kept
ssh root@SERVER systemctl start training-nightly                 # must end without an error
ssh root@SERVER training-server count -data /var/lib/karamazov-training
ssh root@SERVER rm -r /root/karamazov-state-before               # it holds router numbers
```

If the script says that the Caddyfile holds something it did not write, put `KEEP_CADDY=yes` before `sh setup.sh`. The Caddy settings are the
same as in 2.7.0. When it replaces the file, the earlier one stays beside it as `Caddyfile.before-DATE`. Use the new `fetch.sh`, `tidy.py`
and `prepare.py` from then on, because the list of deletions has the day in it now.

## Test

```sh
go vet ./... && go test -race ./...
python3 path_test.py                  # routers, server, sorting and training together
python3 -m unittest discover -s ../tests -p "test_training*"     # the router's side, setup.sh and tidy.py
```
