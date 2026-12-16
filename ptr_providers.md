# PTR/rDNS Automation Providers

This document lists VPS and cloud hosting providers that offer APIs to programmatically manage PTR (rDNS) records. Automating PTR record updates is critical for maintaining email deliverability, especially when rotating through multiple IP addresses.

The `deploy.sh` script in this project is designed to integrate with these providers. To use it, set the `PTR_PROVIDER` and `API_TOKEN` variables in your `config.env` file.

## Supported Providers & API Documentation

| Provider | `PTR_PROVIDER` Value | API Documentation | Notes |
|---|---|---|---|
| **Vultr** | `vultr` | [Vultr API v2](https://www.vultr.com/api/#tag/dns) | Vultr has first-class support for PTR record updates via their API. You can manage reverse DNS for your instances directly. |
| **DigitalOcean** | `digitalocean` | [DigitalOcean API v2](https://docs.digitalocean.com/reference/api/api-reference/#tag/Actions) | PTR records are managed via Droplet actions. You can update the `ptr` record for a given Droplet IP. |
| **Linode** | `linode` | [Linode API v4](https://www.linode.com/docs/api/networking/#rdns-update) | Linode provides a specific API endpoint for updating RDNS (PTR) records for your IP addresses. |
| **Hetzner** | `hetzner` | [Hetzner Cloud API](https://docs.hetzner.cloud/#actions-14) | PTR records are managed via the "actions" endpoint for a server. You can change the `ptr` record for both IPv4 and IPv6 addresses. |
| **UpCloud** | `upcloud` | [UpCloud API](https://developers.upcloud.com/1.3/6-servers/#modify-server) | You can modify a server's configuration, including its `hostname`, which in turn updates the PTR record. |
| **OVH** | `ovh` | [OVH API](https://api.ovh.com/console/#/ip/{ip}/reverse) | OVH provides a dedicated API endpoint for managing reverse DNS on IP addresses. |

## How to Add a New Provider

To add support for a new provider, you would typically need to:

1.  **Review their API documentation** for PTR/rDNS management.
2.  **Implement the logic** in a new script or by extending the `deploy.sh` script.
3.  The script needs to make a cURL or similar API request to the provider's endpoint, authenticating with your API token and providing the new PTR value (e.g., `mail.yourdomain.com`).

This project's architecture is designed to make adding new providers straightforward.