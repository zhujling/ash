This directory contains the ASH frontend (static files).

Deployment: served by Nginx on the Hong Kong server, same domain as the
signaling service. config.js points to the signaling base URL (empty = same
origin). No build step required.

If you prefer to keep the frontend on Cloudflare Pages, upload these files
and set signalingBase in config.js to https://<your-signal-domain>.
