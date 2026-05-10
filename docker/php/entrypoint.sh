#!/usr/bin/env bash
set -e

mkdir -p /etc/apache2/ssl

if [ ! -f /etc/apache2/ssl/server.crt ] || [ ! -f /etc/apache2/ssl/server.key ]; then
    openssl req -x509 -nodes -newkey rsa:2048 \
        -keyout /etc/apache2/ssl/server.key \
        -out /etc/apache2/ssl/server.crt \
        -days 365 \
        -subj "/CN=localhost"
fi

# Ensure encrypted files directory is writable on container start.
chown -R www-data:www-data /var/www/html/storage/encrypted_files
chmod -R 775 /var/www/html/storage/encrypted_files

exec apache2-foreground
