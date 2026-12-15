package store

import "context"

func (s *Store) SchemaCounts(ctx context.Context) (regularTables, totalTables, triggers int, err error) {
	s.writeM.Lock()
	defer s.writeM.Unlock()
	return s.schemaCountsUnlocked(ctx)
}

func (s *Store) schemaCountsUnlocked(ctx context.Context) (int, int, int, error) {
	return schemaCountsOn(ctx, s.db)
}

func schemaCountsOn(ctx context.Context, q sqlQueryer) (int, int, int, error) {
	var reg, tot, trg int
	if err := q.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE '%_fts%' AND name NOT LIKE 'sqlite_%'",
	).Scan(&reg); err != nil {
		return 0, 0, 0, err
	}
	if err := q.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
	).Scan(&tot); err != nil {
		return 0, 0, 0, err
	}
	if err := q.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'",
	).Scan(&trg); err != nil {
		return 0, 0, 0, err
	}
	return reg, tot, trg, nil
}
