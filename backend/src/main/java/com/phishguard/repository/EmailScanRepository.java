package com.phishguard.repository;

import com.phishguard.entity.EmailScan;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface EmailScanRepository extends JpaRepository<EmailScan, Long> {
}
