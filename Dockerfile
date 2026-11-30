FROM php:8.2-apache

# GD with JPEG/PNG/WebP support is required for server-side image validation
# and re-encoding (section 3). pdo_mysql for the database.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libfreetype6-dev \
        libjpeg62-turbo-dev \
        libpng-dev \
        libwebp-dev \
    && docker-php-ext-configure gd --with-freetype --with-jpeg --with-webp \
    && docker-php-ext-install -j"$(nproc)" gd pdo pdo_mysql \
    && a2enmod rewrite headers \
    && rm -rf /var/lib/apt/lists/*

# Hardened PHP configuration (Section 2). display_errors is off for web
# requests; application-level error handling writes details to the log only.
RUN printf '%s\n' \
        'expose_php = Off' \
        'display_errors = Off' \
        'display_startup_errors = Off' \
        'log_errors = On' \
        'html_errors = Off' \
        'error_log = /dev/stderr' \
        'allow_url_include = Off' \
        'allow_url_fopen = Off' \
        'cgi.fix_pathinfo = 0' \
        'date.timezone = UTC' \
        'file_uploads = On' \
        'memory_limit = 256M' \
        'upload_max_filesize = 5M' \
        'post_max_size = 8M' \
        'max_input_vars = 1000' \
        'max_input_time = 60' \
        'max_execution_time = 30' \
        'session.use_strict_mode = 1' \
        'session.use_only_cookies = 1' \
        'session.use_trans_sid = 0' \
        'session.cookie_httponly = 1' \
        'session.cookie_samesite = Lax' \
        'session.sid_length = 48' \
        'session.sid_bits_per_character = 6' \
        'session.gc_maxlifetime = 32400' \
    > /usr/local/etc/php/conf.d/zz-security.ini

# Apache hardening: no version banner, no TRACE, safe defaults. The CSP is
# emitted per request by PHP so the nonce stays unique; Apache sets only the
# static headers as defence in depth for static files.
COPY docker/apache-security.conf /etc/apache2/conf-available/zz-security.conf
RUN a2enconf zz-security

WORKDIR /var/www/html

# Private, writable storage for uploaded images. It lives outside the
# DocumentRoot (/var/www/html/public), so the web server can never execute or
# list these files; they are served through /media.php instead.
RUN mkdir -p /var/www/html/storage/avatars /var/www/html/storage/products \
    && chown -R www-data:www-data /var/www/html/storage \
    && chmod 0750 /var/www/html/storage /var/www/html/storage/avatars /var/www/html/storage/products

# Serve only the public directory; application code stays outside the web root.
ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
RUN sed -ri 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf \
    && sed -ri 's!/var/www/!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/apache2.conf

EXPOSE 80
