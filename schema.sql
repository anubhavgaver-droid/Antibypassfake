CREATE TABLE IF NOT EXISTS abp_tokens(token TEXT PRIMARY KEY,user_id TEXT,bot TEXT,min_s INTEGER,max_s INTEGER,created INTEGER,opened INTEGER,claimed INTEGER,status TEXT DEFAULT 'pending',reason TEXT,ip TEXT,asn INTEGER,ref TEXT,ua TEXT,xrw TEXT,sfs TEXT);
CREATE INDEX IF NOT EXISTS idx_abp_user ON abp_tokens(user_id,created);
