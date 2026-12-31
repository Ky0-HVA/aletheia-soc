package io.aletheia.soc.cep;

import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.cep.nfa.aftermatch.AfterMatchSkipStrategy;
import org.apache.flink.cep.pattern.Pattern;

import java.time.Duration;

public final class CEPPatterns {
    private CEPPatterns() {}

    public static Pattern<OCSFEvent, OCSFEvent> build(CepRule rule) {
        if (rule.steps == null || rule.steps.isEmpty()) {
            throw new IllegalArgumentException("CEP rule '" + rule.name + "' has no steps");
        }
        Pattern<OCSFEvent, OCSFEvent> pat = null;
        for (int i = 0; i < rule.steps.size(); i++) {
            CepRule.Step s = rule.steps.get(i);
            Pattern<OCSFEvent, OCSFEvent> seg =
                (i == 0) ? Pattern.<OCSFEvent>begin(s.as, AfterMatchSkipStrategy.skipPastLastEvent())
                         : pat.followedBy(s.as);
            if (s.distinct != null && (s.distinct.isEmpty() || s.times_or_more < 2 || s.within_seconds <= 0 || rule.steps.size() > 1)) {
                throw new IllegalArgumentException("CEP rule '" + rule.name + "': `distinct` names the fields to count, in a rule of "
                    + "one step with times_or_more >= 2 and within_seconds");
            }
            seg = seg.where(WhereDSL.compile(rule, i));
            if (s.times_or_more >= 2) {
                seg = seg.timesOrMore(s.times_or_more);

                if (i < rule.steps.size() - 1) seg = seg.greedy();
            }
            if (s.within_seconds > 0)  seg = seg.within(Duration.ofSeconds(s.within_seconds));
            pat = seg;
        }
        return pat;
    }
}
