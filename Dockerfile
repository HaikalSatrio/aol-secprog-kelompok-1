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

# Secure PHP configurations for development & secure file upload
RUN echo "file_uploads = On" >> /usr/local/etc/php/conf.d/custom.ini \
    && echo "memory_limit = 256M" >> /usr/local/etc/php/conf.d/custom.ini \
    && echo "upload_max_filesize = 5M" >> /usr/local/etc/php/conf.d/custom.ini \
    && echo "post_max_size = 8M" >> /usr/local/etc/php/conf.d/custom.ini \
    && echo "session.cookie_httponly = 1" >> /usr/local/etc/php/conf.d/custom.ini \
    && echo "session.use_only_cookies = 1" >> /usr/local/etc/php/conf.d/custom.ini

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
