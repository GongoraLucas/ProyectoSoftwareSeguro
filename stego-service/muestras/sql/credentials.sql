CREATE TABLE demo_credentials (
    username VARCHAR(100) PRIMARY KEY,
    password_hash VARCHAR(32) NOT NULL
);
INSERT INTO demo_credentials (username, password_hash)
VALUES ('demo', md5('DEMO_ONLY_123456'));
