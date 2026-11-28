package com.phishguard.repository;

import com.phishguard.entity.ScanResult;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ScanResultRepository extends JpaRepository<ScanResult, Long> {
    Optional<ScanResult> findByScanId(Long scanId);
}
