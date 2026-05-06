#!/usr/bin/env bash
set -e

# Ensure encrypted files directory is writable on container start.
chown -R www-data:www-data /var/www/html/storage/encrypted_files
chmod -R 775 /var/www/html/storage/encrypted_files

exec apache2-foreground
