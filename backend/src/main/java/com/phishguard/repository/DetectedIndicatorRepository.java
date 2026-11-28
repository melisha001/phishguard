package com.phishguard.repository;

import com.phishguard.entity.DetectedIndicator;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface DetectedIndicatorRepository extends JpaRepository<DetectedIndicator, Long> {
    List<DetectedIndicator> findByScanId(Long scanId);
}
