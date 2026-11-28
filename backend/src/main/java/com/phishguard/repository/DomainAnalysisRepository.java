package com.phishguard.repository;

import com.phishguard.entity.DomainAnalysis;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface DomainAnalysisRepository extends JpaRepository<DomainAnalysis, Long> {
    Optional<DomainAnalysis> findByScanId(Long scanId);
}
