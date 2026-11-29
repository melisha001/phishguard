package com.phishguard.comparison;

import com.phishguard.entity.WebsiteChangeEvent;
import com.phishguard.entity.WebsiteSnapshot;
import java.util.List;

public interface WebsiteComparisonService {

    WebsiteChangeEvent compareSnapshots(
        WebsiteSnapshot previous,
        WebsiteSnapshot current,
        List<String> previousIndicators,
        List<String> currentIndicators
    );

    WebsiteChangeEvent compareAndPersist(
        WebsiteSnapshot previous,
        WebsiteSnapshot current,
        List<String> previousIndicators,
        List<String> currentIndicators
    );

    WebsiteChangeEvent updateFinalScoreAndPersist(WebsiteChangeEvent event, int finalCurrentScore);
}
