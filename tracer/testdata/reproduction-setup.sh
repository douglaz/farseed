printf '%s\n' active > active &&
printf '%s\n' enabled > enabled &&
printf '%s\n' 'tcp LISTEN 0 128 127.0.0.1:8080 *:*' > listeners
