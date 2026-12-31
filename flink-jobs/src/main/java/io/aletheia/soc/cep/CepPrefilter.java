package io.aletheia.soc.cep;

import io.aletheia.soc.model.OCSFEvent;
import org.apache.flink.cep.nfa.aftermatch.SkipPastLastStrategy;
import org.apache.flink.cep.pattern.GroupPattern;
import org.apache.flink.cep.pattern.Pattern;
import org.apache.flink.cep.pattern.Quantifier;
import org.apache.flink.cep.pattern.Quantifier.ConsumingStrategy;
import org.apache.flink.cep.pattern.Quantifier.QuantifierProperty;
import org.apache.flink.cep.pattern.WithinType;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

public final class CepPrefilter implements Serializable {
    private static final long serialVersionUID = 1L;
    private static final CepPrefilter EVERY_EVENT = new CepPrefilter(null, null);

    private final WhereDSL.Compiled[] steps;
    private final String[] entity;

    private CepPrefilter(WhereDSL.Compiled[] steps, String[] entity) {
        this.steps = steps;
        this.entity = entity;
    }

    public static CepPrefilter of(CepRule rule, Pattern<OCSFEvent, ?> pattern) {
        if (!(pattern.getAfterMatchSkipStrategy() instanceof SkipPastLastStrategy)) return EVERY_EVENT;
        List<WhereDSL.Compiled> steps = new ArrayList<>();
        boolean repeats = false;
        for (Pattern<OCSFEvent, ?> p = pattern; p != null; p = p.getPrevious()) {
            boolean endsGreedy = p == pattern && p.getQuantifier().hasProperty(QuantifierProperty.GREEDY);
            if (endsGreedy || !ignoresWhatItCannotTake(p)) return EVERY_EVENT;
            Object cond = p.getCondition();
            if (!(cond instanceof WhereDSL.Compiled c) || c.unconditional) return EVERY_EVENT;
            steps.add(0, c);
            repeats |= p.getTimes() != null && p.getTimes().getFrom() >= 2;
        }
        String[] entity = null;
        if (!rule.keep_empty_key && (repeats || steps.size() > 1) && rule.key_by != null) {
            entity = rule.key_by.stream().filter(f -> !"tenant_id".equals(f)).toArray(String[]::new);
        }
        return new CepPrefilter(steps.toArray(new WhereDSL.Compiled[0]),
                                entity == null || entity.length == 0 ? null : entity);
    }

    private static boolean ignoresWhatItCannotTake(Pattern<OCSFEvent, ?> p) {
        if (p instanceof GroupPattern || p.getUntilCondition() != null) return false;

        for (WithinType w : WithinType.values()) {
            if (w != WithinType.FIRST_AND_LAST && p.getWindowSize(w).isPresent()) return false;
        }
        if (p.getTimes() != null && p.getTimes().getWindowSize().isPresent()) return false;
        Quantifier q = p.getQuantifier();
        if (q.hasProperty(QuantifierProperty.OPTIONAL)) return false;
        if (p.getPrevious() != null && q.getConsumingStrategy() != ConsumingStrategy.SKIP_TILL_NEXT) return false;
        return q.hasProperty(QuantifierProperty.SINGLE)
            || (q.hasProperty(QuantifierProperty.LOOPING)
                && q.getInnerConsumingStrategy() == ConsumingStrategy.SKIP_TILL_NEXT);
    }

    public boolean passes(OCSFEvent e) throws Exception {
        return steps == null || (anyStepMayHold(e) && !emptyKey(e));
    }

    private boolean anyStepMayHold(OCSFEvent e) throws Exception {
        for (WhereDSL.Compiled s : steps) if (s.mayHold(e)) return true;
        return false;
    }

    private boolean emptyKey(OCSFEvent e) {
        if (entity == null) return false;
        for (String f : entity) {
            String v = WhereDSL.strField(e, f);
            if (v != null && !v.isEmpty()) return false;
        }
        return true;
    }
}
