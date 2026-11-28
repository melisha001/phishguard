package com.phishguard.repository;

import com.phishguard.entity.WebsiteSnapshot;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface WebsiteSnapshotRepository extends JpaRepository<WebsiteSnapshot, Long> {
    Optional<WebsiteSnapshot> findTopByUserIdAndCanonicalUrlOrderByVersionNumberDesc(Long userId, String canonicalUrl);
    Optional<WebsiteSnapshot> findTopByUserIsNullAndCanonicalUrlOrderByVersionNumberDesc(String canonicalUrl);
    List<WebsiteSnapshot> findByUserIdAndCanonicalUrlOrderByVersionNumberDesc(Long userId, String canonicalUrl);
    List<WebsiteSnapshot> findByCanonicalUrlOrderByVersionNumberDesc(String canonicalUrl);
    List<WebsiteSnapshot> findByUserIdOrderByCreatedAtDesc(Long userId);
    Optional<WebsiteSnapshot> findByScanId(Long scanId);
}
