# Two machines: pair them, share a file, send a file

`asupersync atp serve` can run two services beside its receiver:

- The **discovery service** answers `atp pair`, `share`, `get` and `seed`. You hand out a code, and
  the other machine fetches the file with it.
- The **transfer service** answers `atp send FILE PEER@HOST:PORT`, `transfer-status`, `resume`,
  `cancel` and `inbox`. A file goes to the inbox of the other machine, and an interrupted transfer
  continues where it stopped.

Both are experimental, are not in 0.7.0, and run only if you name them. They listen on loopback
addresses only, so the two machines reach each other through SSH.

This page sets up the machines of Alice and Bob. `tests/atp_network_e2e.rs` runs its commands word
by word and in this order. It has one computer, though: each machine is a home directory of its own,
other ports stand for these, and nothing runs `ssh` or `scp`.

## Before you start

- Both machines have an `asupersync` that was built from the same source.
- Bob can log in to Alice's machine with SSH. It is called `alice-host` here.
- All commands run in the home directory.

## 1. Tokens

Each machine has an accounts file with the names and tokens of everybody whom its services admit.

```sh
# On Alice's machine
asupersync atp keygen --peer alice --accounts accounts.json --auth-token-file alice.token
asupersync atp keygen --peer bob --accounts accounts.json --auth-token-file between.token
```

The first token is Alice's own. It opens everything on her machine, so it stays there. The second one
is for the two machines together. Bob fetches it, creates a token of his own, and adds Alice with the
common one:

```sh
# On Bob's machine
scp alice-host:between.token between.token
asupersync atp keygen --peer bob --accounts accounts.json --auth-token-file bob.token
asupersync atp keygen --peer alice --accounts accounts.json --existing-token-file between.token
```

## 2. Services and tunnel

These commands run until you stop them, so each one needs a terminal of its own.

```sh
# On Alice's machine
asupersync atp serve --owner alice --accounts accounts.json \
  --discovery-listen 127.0.0.1:7301 --control-listen 127.0.0.1:7302 --transfer-listen 127.0.0.1:7303
```

```sh
# On Bob's machine
asupersync atp serve --owner bob --accounts accounts.json \
  --discovery-listen 127.0.0.1:7301 --control-listen 127.0.0.1:7302 --transfer-listen 127.0.0.1:7303
```

One SSH connection of Bob is enough for both directions. It takes him to Alice's discovery service at
`127.0.0.1:7311`, and it takes Alice to the place where Bob's machine receives files at
`127.0.0.1:7313`:

```sh
# On Bob's machine
ssh -N -L 127.0.0.1:7311:127.0.0.1:7301 -R 127.0.0.1:7313:127.0.0.1:7303 alice-host
```

`--control-listen` needs no tunnel. It is for the commands on the same machine.

## 3. Pair

```sh
# On Alice's machine
asupersync atp pair initiate --peer-hint bob \
  --service 127.0.0.1:7301 --caller alice --auth-token-file alice.token
```

This prints a `pairing_token` and a `confirmation_phrase`. Alice gives both to Bob, the phrase best by
telephone. Bob has five minutes:

```sh
# On Bob's machine
asupersync atp pair confirm - - \
  --service 127.0.0.1:7311 --caller bob --auth-token-file between.token
```

Each `-` stands for a line that the command reads: first the token, then the phrase. Nobody else on
Bob's machine sees them in the list of processes, and they do not end up in the history of his shell.

## 4. Share a file

A share is for paired machines unless `--policy` says otherwise, and it allows one download within an
hour.

```sh
# On Alice's machine
asupersync atp share notes.txt \
  --service 127.0.0.1:7301 --caller alice --auth-token-file alice.token
```

Bob types the `share_code` that this prints:

```sh
# On Bob's machine
asupersync atp get - . --policy allow-listed --accept \
  --service 127.0.0.1:7311 --caller bob --auth-token-file between.token
```

`notes.txt` is now in Bob's home directory, and its digest was checked.

## 5. Send a file

Alice's service sends the file, and the command waits for it. If the command ends early, the service
goes on.

```sh
# On Alice's machine
asupersync atp send film.mkv bob@127.0.0.1:7313 \
  --service 127.0.0.1:7302 --caller alice --auth-token-file alice.token
```

The file waits in Bob's inbox for 24 hours. `TRANSFER_ID` stands for the ID in the list:

```sh
# On Bob's machine
asupersync atp inbox list --service 127.0.0.1:7302 --caller bob --auth-token-file bob.token
asupersync atp inbox accept TRANSFER_ID ~/film.mkv \
  --service 127.0.0.1:7302 --caller bob --auth-token-file bob.token
```

## 6. When a transfer stops

If the connection breaks or a machine restarts, the transfer has the stage `checkpointed`, and
`resume` sends what is missing. `cancel` ends a transfer that has not arrived yet, and nothing of it
gets into the inbox.

```sh
# On Alice's machine
asupersync atp transfer-status TRANSFER_ID \
  --service 127.0.0.1:7302 --caller alice --auth-token-file alice.token
asupersync atp resume TRANSFER_ID \
  --service 127.0.0.1:7302 --caller alice --auth-token-file alice.token
asupersync atp cancel TRANSFER_ID \
  --service 127.0.0.1:7302 --caller alice --auth-token-file alice.token
```

## 7. Stop

Ctrl-C or SIGTERM ends `atp serve`: it closes its ports, writes its state and exits with 0. A second
one ends it at once. What it keeps is in `~/.atp`, or where `--data-dir` says.

## What the other machine can do

With `between.token`, Bob's machine can do this at Alice's services, and the same holds the other way
round:

- confirm a pairing, and fetch what is shared with it;
- put files into Alice's inbox. They wait there until she accepts or rejects them.

It cannot share, send or read other files of Alice, see transfers that are not its own, or accept
anything in her inbox. It can fill her disk, so exchange tokens only with machines that you trust that
far.

Whoever has a login on one of the two machines can connect to the ports there, but gets nowhere
without a token. `atp keygen` creates its files so that only their owner can read them, and the
services refuse files that others can read.
