-- Application tables and indexes only. Runtime records are created after installation.

CREATE TABLE ai_investigation_jobs (
                job_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                model TEXT NOT NULL,
                created_at TEXT NOT NULL,
                started_at TEXT,
                completed_at TEXT,
                report TEXT,
                error TEXT
            );

CREATE TABLE honeypot_events (
                source_event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                session_id TEXT,
                source_ip TEXT,
                service TEXT,
                event_type TEXT,
                risk_level TEXT,
                event_json TEXT NOT NULL
            );
