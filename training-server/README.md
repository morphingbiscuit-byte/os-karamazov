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
nightly job has stored. Then put `https://training.example.org/v1` into `SERVER` in `daemon/karamazov-ml/training_share.py` and release.

## Use

```sh
ssh root@SERVER training-server invite -data /var/lib/karamazov-training    # a code for one router of someone you know
sh fetch.sh root@SERVER data                                               # copy new days, apply deletions
python3 prepare.py data sorted                                              # needs numpy
python3 train.py sorted                                                     # needs scikit-learn
```

Fetch at least once a week, because deletions reach your copy only then. Never train on the server.

`prepare.py` prints which routers are held back and why, and which rules were most often marked as false.
`train.py` prints `"ship": true` only when all of its tests passed. It needs at least 10 known routers and 30 in all, and confirmed attacks in the
test groups 0 and 1, so run attack tests in your own networks and confirm them.

## Test

```sh
go vet ./... && go test -race ./...
python3 path_test.py                  # routers, server, sorting and training together
```
