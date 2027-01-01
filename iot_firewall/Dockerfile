FROM alpine:3.22
RUN apk add --no-cache python3 iptables iproute2 tzdata
COPY firewall.py index.html /app/
CMD ["python3", "-u", "/app/firewall.py"]
