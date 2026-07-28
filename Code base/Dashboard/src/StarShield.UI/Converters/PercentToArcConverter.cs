using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;

namespace StarShield.UI.Converters;






public sealed class PercentToArcConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var percent = System.Convert.ToDouble(value, culture);
        percent = Math.Clamp(percent, 0, 100);

        double diameter = 135;
        double thickness = 12;
        if (parameter is string p)
        {
            var parts = p.Split(',');
            if (parts.Length == 2 &&
                double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var d) &&
                double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out var t))
            {
                diameter = d;
                thickness = t;
            }
        }

        double angle = percent / 100.0 * 360.0;
        if (angle <= 0.01) return Geometry.Empty;
        if (angle >= 359.99) angle = 359.99;

        double radius = (diameter - thickness) / 2;
        var center = new System.Windows.Point(diameter / 2, diameter / 2);
        const double startAngleDeg = -90;
        double endAngleDeg = startAngleDeg + angle;

        var startPoint = PointOnCircle(center, radius, startAngleDeg);
        var endPoint = PointOnCircle(center, radius, endAngleDeg);
        bool isLargeArc = angle > 180;

        var figure = new PathFigure { StartPoint = startPoint, IsClosed = false };
        figure.Segments.Add(new ArcSegment(
            endPoint,
            new System.Windows.Size(radius, radius),
            0,
            isLargeArc,
            SweepDirection.Clockwise,
            isStroked: true));

        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        geometry.Freeze();
        return geometry;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static System.Windows.Point PointOnCircle(System.Windows.Point center, double radius, double angleDegrees)
    {
        double angleRad = angleDegrees * Math.PI / 180.0;
        return new System.Windows.Point(
            center.X + radius * Math.Cos(angleRad),
            center.Y + radius * Math.Sin(angleRad));
    }
}
