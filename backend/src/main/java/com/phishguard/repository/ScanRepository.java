package com.phishguard.repository;

import com.phishguard.entity.Scan;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import java.util.List;
import java.util.Optional;

@Repository
public interface ScanRepository extends JpaRepository<Scan, Long> {
    Optional<Scan> findByPublicId(String publicId);
    List<Scan> findAllByOrderByCreatedAtDesc();
    List<Scan> findByUrlHashOrderByCreatedAtDesc(String urlHash);
    List<Scan> findByScanTypeOrderByCreatedAtDesc(String scanType);
    long countByRiskCategory(String riskCategory);
}
