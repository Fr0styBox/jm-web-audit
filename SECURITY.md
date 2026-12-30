# Security and responsible usage

JM Web Audit is a local, read-only HTTP and static HTML analysis tool, not a penetration-testing product.

- Audit only websites you own or are explicitly authorized to inspect.
- The web interface is designed for trusted local users and binds to 127.0.0.1. Do not deploy it publicly or expose it with a reverse proxy or tunnel. Public multi-tenant scanning would require separate network isolation, destination validation, abuse controls, and authentication.
- HTTP links and redirects may have side effects on poorly designed servers. Use the single-page option when uncertain.
- Do not enter credentials, private tokens or sensitive target URLs into the tool, and review reports before sharing.
- If you find a security problem in this project, contact the maintainer through https://jafar.lol rather than posting exploit details, secrets, or customer information publicly. Include the version, affected component, and a minimally reproducible description.

This project does not promise a vulnerability response deadline, a bug bounty, or complete website security.
