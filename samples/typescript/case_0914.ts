function process_feedback_914(lab: any, actor: any, payload: any) {
    const output = lab.submit("feedback", actor, payload);
    return output;
}
