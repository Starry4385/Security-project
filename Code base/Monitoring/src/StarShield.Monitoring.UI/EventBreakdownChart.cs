using System.Windows;
using System.Windows.Media;

namespace StarShield.Monitoring.UI;

/// <summary>Renders one segmented donut from the live monitoring counters.</summary>
public sealed class EventBreakdownChart : FrameworkElement
{
    public static readonly DependencyProperty AllowedProperty = Register(nameof(Allowed));
    public static readonly DependencyProperty SuspiciousProperty = Register(nameof(Suspicious));
    public static readonly DependencyProperty BlockedProperty = Register(nameof(Blocked));
    public static readonly DependencyProperty OthersProperty = Register(nameof(Others));

    public double Allowed { get => (double)GetValue(AllowedProperty); set => SetValue(AllowedProperty, value); }
    public double Suspicious { get => (double)GetValue(SuspiciousProperty); set => SetValue(SuspiciousProperty, value); }
    public double Blocked { get => (double)GetValue(BlockedProperty); set => SetValue(BlockedProperty, value); }
    public double Others { get => (double)GetValue(OthersProperty); set => SetValue(OthersProperty, value); }

    private static DependencyProperty Register(string name) =>
        DependencyProperty.Register(name, typeof(double), typeof(EventBreakdownChart),
            new FrameworkPropertyMetadata(0d, FrameworkPropertyMetadataOptions.AffectsRender));

    protected override void OnRender(DrawingContext drawingContext)
    {
        base.OnRender(drawingContext);
        var center = new Point(ActualWidth / 2, ActualHeight / 2);
        var outerRadius = Math.Max(0, Math.Min(ActualWidth, ActualHeight) / 2 - 2);
        var innerRadius = outerRadius * 0.69;
        if (outerRadius <= 0) return;

        var values = new[] { Allowed, Suspicious, Blocked, Others };
        var brushes = new[] { Brush("#42BE74"), Brush("#FFB000"), Brush("#FF3A62"), Brush("#168DFF") };
        var total = values.Sum(value => Math.Max(0, value));

        drawingContext.DrawEllipse(Brush("#0B2C3D"), null, center, outerRadius, outerRadius);
        if (total > 0)
        {
            var nonZero = values.Count(value => value > 0);
            if (nonZero == 1)
            {
                drawingContext.DrawEllipse(brushes[Array.FindIndex(values, value => value > 0)],
                    null, center, outerRadius, outerRadius);
            }
            else
            {
                var angle = -90d;
                for (var index = 0; index < values.Length; index++)
                {
                    if (values[index] <= 0) continue;
                    var sweep = values[index] / total * 360d;
                    var gap = Math.Min(2.2d, sweep * 0.18d);
                    DrawSegment(drawingContext, center, innerRadius, outerRadius,
                        angle + gap / 2, sweep - gap, brushes[index]);
                    angle += sweep;
                }
            }
        }

        drawingContext.DrawEllipse(Brush("#06152D"), null, center, innerRadius, innerRadius);
    }

    private static void DrawSegment(DrawingContext context, Point center, double innerRadius,
        double outerRadius, double startAngle, double sweepAngle, Brush brush)
    {
        if (sweepAngle <= 0) return;
        var endAngle = startAngle + sweepAngle;
        var outerStart = PointAt(center, outerRadius, startAngle);
        var outerEnd = PointAt(center, outerRadius, endAngle);
        var innerEnd = PointAt(center, innerRadius, endAngle);
        var innerStart = PointAt(center, innerRadius, startAngle);
        var largeArc = sweepAngle > 180;

        var figure = new PathFigure { StartPoint = outerStart, IsClosed = true, IsFilled = true };
        figure.Segments.Add(new ArcSegment(outerEnd, new Size(outerRadius, outerRadius), 0,
            largeArc, SweepDirection.Clockwise, true));
        figure.Segments.Add(new LineSegment(innerEnd, true));
        figure.Segments.Add(new ArcSegment(innerStart, new Size(innerRadius, innerRadius), 0,
            largeArc, SweepDirection.Counterclockwise, true));
        context.DrawGeometry(brush, null, new PathGeometry([figure]));
    }

    private static Point PointAt(Point center, double radius, double angle)
    {
        var radians = angle * Math.PI / 180d;
        return new Point(center.X + radius * Math.Cos(radians), center.Y + radius * Math.Sin(radians));
    }

    private static SolidColorBrush Brush(string value)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(value));
        brush.Freeze();
        return brush;
    }
}
