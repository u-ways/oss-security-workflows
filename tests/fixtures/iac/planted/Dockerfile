# Planted IaC fixture: insecure on purpose (floating base tag, runs as root).
FROM ubuntu:latest
RUN echo "planted fixture" > /fixture.txt
USER root
CMD ["cat", "/fixture.txt"]
