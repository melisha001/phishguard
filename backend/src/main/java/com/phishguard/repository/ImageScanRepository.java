package com.phishguard.repository;

import com.phishguard.entity.ImageScan;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ImageScanRepository extends JpaRepository<ImageScan, Long> {
}
