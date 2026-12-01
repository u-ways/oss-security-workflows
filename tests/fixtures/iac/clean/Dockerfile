# Clean IaC fixture: a pinned base image and a non-root user.
FROM ubuntu:26.04@sha256:0000000000000000000000000000000000000000000000000000000000000000
RUN echo "clean fixture" > /fixture.txt
USER 10001
HEALTHCHECK CMD ["test", "-f", "/fixture.txt"]
CMD ["cat", "/fixture.txt"]
