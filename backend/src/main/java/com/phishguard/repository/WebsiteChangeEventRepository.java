package com.phishguard.repository;

import com.phishguard.entity.WebsiteChangeEvent;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface WebsiteChangeEventRepository extends JpaRepository<WebsiteChangeEvent, Long> {
    List<WebsiteChangeEvent> findByCanonicalUrlOrderByCreatedAtDesc(String canonicalUrl);
    Optional<WebsiteChangeEvent> findTopByPreviousSnapshotIdAndCurrentSnapshotId(Long previousSnapshotId, Long currentSnapshotId);
    long countByMutationSeverityIn(List<String> severities);
}
