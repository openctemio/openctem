### Changed: an earlier answer goes back to the AI model only as far as your data setting allows now

- Each answer of the assistant keeps the most sensitive data class it could be written from. When an administrator lowers the class for the assistant, or the organization changes to a model that gets less, the earlier part of a conversation stays readable for the person who asked and is not sent with the next question. The API names the last message that is left out (`not_sent_up_to`), in the conversation and with a new answer.
- The class is also followed while an answer is written: a result that was read while more was allowed is left out of the next model calls.
- While restricted data is sent, earlier questions and answers are masked in full, like the results they were read from.
- **Upgrade note:** no action. Answers written before the upgrade do not say which class they were written from and count as restricted, so a conversation begun before the upgrade starts anew for the model unless the assistant is set to restricted. The person still reads all of it. Migration `ai_answer_data_class` adds an empty column.
- Docs: server/docs/architecture/ai-assistant.md
