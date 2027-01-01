# Access

The VM's mail, calendar, contact, file, and key-value services answer only machines of your tailnet, apart from Diskey's port for jobs, which this page's Jobs paragraphs describe. Each server is a [Tailscale Service](https://tailscale.com/kb/1552/tailscale-services) with its own MagicDNS name. Install Tailscale on each device and sign it in to the tailnet. The tailnet's access rules decide which machines reach which of these names and ports:

| Name | Port | Serves | TLS ends in |
| --- | --- | --- | --- |
| `solomail` | 993 | IMAP | `tailscaled` |
| `solomail` | 443 | DMARC and TLS reports (HTTPS) | `tailscaled` |
| `solomail` | 465 | Submission | `tailscaled` |
| `david` | 443 | CalDAV, CardDAV, and WebDAV | `tailscaled` |
| `diskey` | 7001 | Diskey | Diskey |

On a device of the tailnet with this repository's checkout, `./vm-resources service-addresses` prints the full address of each service. The paragraphs below name its lines.

Every certificate comes from Let's Encrypt through Tailscale, so clients trust it as they are.

**Mail**: Log in as `MAIL_USER` with the mail password. Configure a mail client with the servers and ports of the lines `IMAP` and `Submission`, both with TLS. The client saves its own copy of each sent message in `Sent`. Moving a message into or out of `Junk` trains SoloMail's spam filter.

**Mail reports**: Open the address of the line `Mail reports` to see the report page of the DMARC and TLS reports that other mail servers sent about your domains. SoloMail's documentation covers [what the report page shows and what to do about each result](https://github.com/varuniyer/SoloMail/blob/main/docs/reports.md).

**Calendars and contacts**: Give a CalDAV or CardDAV client the address of the line `Calendars and contacts`, the user name `MAIL_USER`, and the DAVid password.

**Files**: DAVid serves a tree of files under `/files/`. Configure two `rclone` remotes:

- The `david-webdav` remote has `type = webdav`, `vendor = other`, and the address of the line `Files` as its `url`, and it uses `MAIL_USER` and the DAVid password.
- The `webdav` remote has `type = crypt` and `remote = david-webdav:`, and it uses the password and the salt password (`password2`) that `rclone config` prompts for. Crypt encrypts each file's contents and name before the upload, and only these two passwords decrypt them, so keep a copy of both off the device that runs rclone.

Then access it via:
```bash
rclone ls webdav:
```

DAVid stores each file with the time of its upload, and `vendor = other` makes rclone compare sizes only. An encrypted file's size follows from its plaintext size, so a sync through crypt uploads an edit that changes a file's size and skips one that keeps it the same.

**Diskey**: A project is a set of keys of its own, with its own password. Create a project's credential with the administrative password. The [Python client](https://github.com/varuniyer/Diskey) speaks TLS when it receives the certificate authorities to trust, so pass it the system's bundle:
```python
import getpass
import ssl

import diskey

# Type the address of the line Diskey.
name, port = input("Address: ").split(":")
authorities = ssl.get_default_verify_paths().cafile
with diskey.Client(name, int(port), "admin", getpass.getpass("Administrative password: "), ca_file=authorities) as admin:
    admin.set_credential("example", getpass.getpass("New password of example: "))
```
The project then connects with its own name and password.

`diskey backup -from` backs the store up from a machine on the tailnet, as the [Diskey documentation](https://github.com/varuniyer/Diskey/blob/main/docs/backup.md#network-backup) describes. It logs in as `backup`, whose password is the administrative password.

**Jobs**: A batch job on a machine outside the tailnet, such as a Kubernetes pod or a Slurm job, reaches Diskey on the VM's TCP port 7002 (see [Diskey](hardening.md#services)). `./vm-resources provision` prints one line that starts with `job-keys`, which every job takes as its secret. Only the command's output holds that line, so store it as the cluster's secret when it appears. A run that prints a line and then stops can print another on its next run, and the last line printed is the one that works.

In each job, write the line to a file and start Diskey's forwarder beside the job's program:
```bash
diskey forward -server <DOMAIN>:7002 -job-keys job-keys -listen 127.0.0.1:7001 &
```
The program then connects to 127.0.0.1 on port 7001 with its project's name and password, over plain TCP that stays inside the job's machine. Each job holds one connection. Diskey's [Jobs](https://github.com/varuniyer/Diskey/blob/main/docs/server.md#jobs) states how the forwarder logs in, and its [Limits](https://github.com/varuniyer/Diskey/blob/main/docs/limits.md#server) how many jobs the server admits.

**TCPair**: The `tcpair` service, the relay of [TCPair](https://github.com/varuniyer/TCPair), carries SSH from a device outside your tailnet, such as a phone, to a machine behind NAT, such as a laptop. That machine runs `tcpair-agent`, which holds connections open to the VM's TCP port 2223, and the relay pairs each client of the VM's TCP port 2222 with one of them (see [TCPair](hardening.md#services)). TCPair's [Running](https://github.com/varuniyer/TCPair/blob/main/docs/running.md) covers the agent's side, and these steps cover the deployment's:

1. On the machine behind NAT, build the agent and print its hash, as the first step of [Setup of a public relay](https://github.com/varuniyer/TCPair/blob/main/docs/running.md#setup-of-a-public-relay) shows.
2. Set `TCPAIR_AGENT_PUBLIC_KEY_SHA256` in `settings.toml` to that hash, commit, and push. Then run `./vm-resources apply-settings`, which opens both ports in the VM's security group. The push starts a build, and the VM installs its release at the next update check (see [Automatic Updates](architecture.md)).
3. Read the relay's hash from the VM's console output (see [FAQ](faq.md)). The relay logs it at each start, in a line that ends with `the relay's public key has the SHA-256 <hash>`.
4. Start the agent with `-relay <DOMAIN>:2223` and that hash, and keep it running.
5. Point the device's SSH client at `<DOMAIN>`, port 2222. Use public-key authentication, and accept only the host key of the machine behind NAT.
