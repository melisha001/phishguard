package com.phishguard.repository;

import com.phishguard.entity.WebsiteSnapshot;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface WebsiteSnapshotRepository extends JpaRepository<WebsiteSnapshot, Long> {
    Optional<WebsiteSnapshot> findTopByUrlHashOrderByVersionNumberDesc(String urlHash);
    Optional<WebsiteSnapshot> findTopByCanonicalUrlOrderByVersionNumberDesc(String canonicalUrl);
    List<WebsiteSnapshot> findByUrlHashOrderByVersionNumberDesc(String urlHash);
    List<WebsiteSnapshot> findByCanonicalUrlOrderByVersionNumberDesc(String canonicalUrl);
    List<WebsiteSnapshot> findAllByOrderByCreatedAtDesc();
    Optional<WebsiteSnapshot> findByScanId(Long scanId);
}
