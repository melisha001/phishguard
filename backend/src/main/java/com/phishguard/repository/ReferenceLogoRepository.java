package com.phishguard.repository;

import com.phishguard.entity.ReferenceLogo;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ReferenceLogoRepository extends JpaRepository<ReferenceLogo, Long> {
}
