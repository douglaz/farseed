# The app image: Caddy serving dist/served with the page's content policy as a response header,
# certificates from the domain name, and the relay behind /relay/.
# Build context: the repository root, after `scripts/build-web.sh served`.
# 2.11: 2.10.2 answers a precompressed file with 206 Partial Content to a request without a range.
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
COPY packaging/docker/Caddyfile /etc/caddy/Caddyfile
COPY packaging/docker/IMAGE-NOTICES.txt LICENSE-MIT LICENSE-APACHE /usr/share/licenses/farseed/
COPY dist/served /srv/farseed
