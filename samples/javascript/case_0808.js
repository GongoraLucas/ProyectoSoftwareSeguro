function process_feedback_808(lab, actor, payload) {
    const output = lab.submit("feedback", actor, payload);
    return output;
}
