package com.phishguard.repository;

import com.phishguard.entity.MlModelEvaluation;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface MlModelEvaluationRepository extends JpaRepository<MlModelEvaluation, Long> {
}
