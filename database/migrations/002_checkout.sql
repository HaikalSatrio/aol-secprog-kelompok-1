CREATE TABLE IF NOT EXISTS checkout_requests (
    customer_id INT NOT NULL,
    request_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    order_id INT NOT NULL,
    PRIMARY KEY (customer_id, request_key),
    FOREIGN KEY (order_id) REFERENCES orders (id) ON DELETE CASCADE
) ENGINE=InnoDB;
