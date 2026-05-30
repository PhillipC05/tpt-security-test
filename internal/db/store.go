package db

import (
	"fmt"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type Store struct {
	db *gorm.DB
}

func Open(path string) (*Store, error) {
	db, err := gorm.Open(sqlite.Open(path), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	if err := db.AutoMigrate(&ScanJob{}, &Finding{}); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) CreateJob(job *ScanJob) error {
	return s.db.Create(job).Error
}

func (s *Store) UpdateJob(job *ScanJob) error {
	return s.db.Save(job).Error
}

func (s *Store) GetJob(id string) (*ScanJob, error) {
	var job ScanJob
	if err := s.db.First(&job, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &job, nil
}

func (s *Store) ListJobs() ([]ScanJob, error) {
	var jobs []ScanJob
	return jobs, s.db.Order("started_at desc").Find(&jobs).Error
}

func (s *Store) CreateFinding(f *Finding) error {
	return s.db.Create(f).Error
}

func (s *Store) GetFindingsByJob(jobID string) ([]Finding, error) {
	var findings []Finding
	return findings, s.db.Where("job_id = ?", jobID).Find(&findings).Error
}

func (s *Store) GetFinding(id string) (*Finding, error) {
	var f Finding
	if err := s.db.First(&f, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) UpdateFindingStatus(id string, status FindingStatus) error {
	return s.db.Model(&Finding{}).Where("id = ?", id).Update("status", status).Error
}
