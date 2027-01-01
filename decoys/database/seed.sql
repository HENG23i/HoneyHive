-- The image creates reader from MARIADB_PASSWORD_FILE on first start.
-- The root-only bootstrap runs before the server accepts TCP connections.
CREATE DATABASE operations CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE operations;

CREATE TABLE departments (
    department_id SMALLINT UNSIGNED PRIMARY KEY,
    name VARCHAR(80) NOT NULL UNIQUE,
    office VARCHAR(40) NOT NULL
);

CREATE TABLE equipment (
    asset_id VARCHAR(16) PRIMARY KEY,
    department_id SMALLINT UNSIGNED NOT NULL,
    category VARCHAR(48) NOT NULL,
    site VARCHAR(40) NOT NULL,
    status ENUM('active', 'maintenance', 'retired') NOT NULL,
    next_inspection DATE,
    FOREIGN KEY (department_id) REFERENCES departments (department_id)
);

CREATE TABLE service_tickets (
    ticket_id INT UNSIGNED PRIMARY KEY,
    asset_id VARCHAR(16) NOT NULL,
    subject VARCHAR(120) NOT NULL,
    priority ENUM('low', 'normal', 'high') NOT NULL,
    status ENUM('new', 'assigned', 'resolved') NOT NULL,
    opened_at DATETIME NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES equipment (asset_id),
    INDEX ticket_status_opened (status, opened_at)
);

INSERT INTO departments VALUES
    (10, 'Building Operations', 'North Annex'),
    (20, 'Facilities Support', 'Central Works'),
    (30, 'Storage Operations', 'East Depot');

INSERT INTO equipment VALUES
    ('EQ-1842', 10, 'Air handling unit', 'North Annex', 'active', '2027-01-12'),
    ('EQ-2081', 10, 'Water pump', 'North Annex', 'maintenance', '2026-12-03'),
    ('EQ-3105', 20, 'Generator', 'Central Works', 'active', '2027-02-20'),
    ('EQ-4280', 30, 'Loading bay door', 'East Depot', 'active', '2027-01-08'),
    ('EQ-4771', 30, 'Pallet jack', 'East Depot', 'retired', NULL);

INSERT INTO service_tickets VALUES
    (7421, 'EQ-1842', 'Inspect intake filter after service interval', 'normal', 'new', '2026-10-21 09:15:00'),
    (7425, 'EQ-2081', 'Replace worn pressure gauge', 'high', 'assigned', '2026-10-22 13:40:00'),
    (7438, 'EQ-3105', 'Record scheduled load check', 'normal', 'resolved', '2026-11-04 11:20:00'),
    (7440, 'EQ-4280', 'Check south control panel indicator', 'low', 'new', '2026-11-06 15:05:00'),
    (7443, 'EQ-2081', 'Confirm contractor access window', 'normal', 'assigned', '2026-11-11 08:55:00');

ALTER USER 'reader'@'%' WITH MAX_USER_CONNECTIONS 4 MAX_STATEMENT_TIME 3;
GRANT SELECT ON operations.* TO 'reader'@'%';
