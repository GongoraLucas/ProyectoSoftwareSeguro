CREATE TABLE demo_accounts (
    username VARCHAR(100) PRIMARY KEY,
    password VARCHAR(255) NOT NULL
);
INSERT INTO demo_accounts (username, password)
VALUES ('demo', 'DEMO_ONLY_123456');
