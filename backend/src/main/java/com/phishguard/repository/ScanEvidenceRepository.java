package com.phishguard.repository;

import com.phishguard.entity.ScanEvidence;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ScanEvidenceRepository extends JpaRepository<ScanEvidence, Long> {
    List<ScanEvidence> findByScanIdOrderByIdAsc(Long scanId);
}
