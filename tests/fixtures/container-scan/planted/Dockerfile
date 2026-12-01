# Planted container fixture: an image from scratch that carries PyYAML 5.3 metadata
# (CVE-2020-1747), vulnerable on purpose. It holds no Python and runs nothing.
FROM scratch
COPY site-packages/ /usr/lib/python3.12/site-packages/
