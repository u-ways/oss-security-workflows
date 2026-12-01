#!/usr/bin/env bash
# ruleid: bash-curl-pipe-shell
curl -fsSL https://example.test/install.sh | bash
# ruleid: bash-curl-pipe-shell
wget -qO- https://example.test/install.sh | sh
# ok: bash-curl-pipe-shell
curl -fsSL -o install.sh https://example.test/install.sh
