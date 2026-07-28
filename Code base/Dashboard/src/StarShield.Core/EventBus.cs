using StarShield.Core.Model;

namespace StarShield.Core;


public sealed class EventBus
{
    public event Action<TelemetryEvent>? EventPublished;

    public void Publish(TelemetryEvent evt) => EventPublished?.Invoke(evt);
}
