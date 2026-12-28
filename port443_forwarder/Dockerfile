FROM alpine:3.22
RUN apk add --no-cache socat
# Passes the encrypted connection through unchanged, so the certificate of the
# Roborock Local Server is used and renews there. Nothing is decrypted here.
CMD ["socat", "TCP-LISTEN:443,fork,reuseaddr", "TCP:892a6832-roborock-local-server:555"]
