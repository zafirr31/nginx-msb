# nginx-msb

Completely AI generated code to run nginx inside a [microsandbox](https://github.com/superradcompany/microsandbox). The only requirement is giving the compiled binary CAP_NET_BIND_SERVICE, which allows the sandbox to bind to port 80 and 443, which is required for nginx.

To stop the sandbox, it's not possible to use the `msb stop` command. Instead, a stop command is provided in this project to do so.

# Building & running

Building is as simple as:

```bash
cargo build --release
```

Give the compiled binary CAP_NET_BIND_SERVICE

```bash
sudo setcap 'cap_net_bind_service=+ep' ./target/build/nginx-msb
```

Add your nginx configuration to a folder named 'nginx-conf', and the ports to want nginx to be able to access in nginx-msb.toml

> nginx-msb.toml port shouldnt affect ingress but some funky stuff could happen

```bash
mkdir nginx-conf
# add your nginx configuration to nginx-conf. it should be the same as /etc/nginx since we are mounting it there in the sandbox
# note that you need to replace "localhost" with "host.microsandbox.internal" since localhost refers to localhost in the guest while host.microsandbox.internal referes to localhost on the host

cp nginx-msb.toml.example nginx-msb.toml
```

then just execute it

```bash
./target/build/nginx-msb
```

To stop the container

```bash
./target/build/nginx-msb stop
```

# License
MIT
