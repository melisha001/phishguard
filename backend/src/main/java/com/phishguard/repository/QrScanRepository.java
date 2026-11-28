package com.phishguard.repository;

import com.phishguard.entity.QrScan;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface QrScanRepository extends JpaRepository<QrScan, Long> {
}
